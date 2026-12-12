#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only Linux file structure and integrity analysis."""

import argparse
import hashlib
import json
import math
import codecs
import errno
import re
import unittest
import tempfile
from contextlib import contextmanager
import sys
import os
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class ChunkEntropy:
    offset: int
    size: int
    entropy: float


@dataclass
class FileReport:
    path: str
    exists: bool
    size: int
    sha256: Optional[str]
    is_binary: Optional[bool]
    printable_ratio: Optional[float]
    null_byte_ratio: Optional[float]
    entropy: Optional[float]
    unique_bytes: Optional[int]
    longest_byte_run: Optional[int]
    line_count: Optional[int]
    empty_line_count: Optional[int]
    avg_line_length: Optional[float]
    top_bytes: List[Dict[str, Any]]
    chunk_entropy: List[ChunkEntropy]
    notes: List[str]
    mime_type: Optional[str] = None


class FileStructureScanner:
    def __init__(
        self,
        chunk_size: int = 4096,
        max_top_bytes: int = 16,
        stream_threshold: int = 100 * 1024 * 1024,
        follow_symlinks: bool = True
    ) -> None:
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        if max_top_bytes <= 0:
            raise ValueError("max_top_bytes must be positive")
        if stream_threshold <= 0:
            raise ValueError("stream_threshold must be positive")

        self.chunk_size = chunk_size
        self.max_top_bytes = max_top_bytes
        # Legacy CLI option retained; all scans now stream.
        self.stream_threshold = stream_threshold
        self.follow_symlinks = follow_symlinks

    def scan(self, path: str) -> FileReport:
        """Use the same bounded streaming implementation for every file size."""
        result = FileReport(
            path=path, exists=True, size=0, sha256=None,
            is_binary=None, printable_ratio=None, null_byte_ratio=None,
            entropy=None, unique_bytes=None, longest_byte_run=None,
            line_count=None, empty_line_count=None, avg_line_length=None,
            top_bytes=[], chunk_entropy=[], notes=[],
        )
        try:
            with open_regular(path, self.follow_symlinks) as stream:
                before = os.fstat(stream.fileno())
                result.size = before.st_size
                metrics = analyze_stream(stream, self.chunk_size, 10000)
                after = os.fstat(stream.fileno())
                if fingerprint(before) != fingerprint(after) or metrics["bytes_processed"] != before.st_size:
                    result.notes.append("file changed during analysis; results incomplete")
                    return result
                result.sha256 = metrics["hashes"]["sha256"]
                result.entropy = metrics["whole_file_entropy"]
                result.unique_bytes = len(metrics["counts"])
                result.longest_byte_run = metrics["longest_run"]
                result.printable_ratio = metrics["printable_ratio"]
                result.null_byte_ratio = metrics["null_ratio"]
                result.is_binary = not metrics["text_like"]
                if not result.is_binary:
                    result.line_count = metrics["lines"]
                    result.empty_line_count = metrics["empty_lines"]
                    result.avg_line_length = metrics["average_line_length"]
                result.top_bytes = self._top_bytes_from_counter(metrics["counts"], result.size)
                result.chunk_entropy = [
                    ChunkEntropy(x["offset"], x["size"], x["entropy"])
                    for x in metrics["blocks"]
                ]
                self._add_notes(result.notes, result.size, result.entropy,
                                result.null_byte_ratio, result.is_binary, metrics["head"])
                if metrics["blocks_omitted"]:
                    result.notes.append("chunk records limited to first 10000 blocks")
        except FileNotFoundError:
            result.exists = False
            result.notes.append("file does not exist")
        except (OSError, ValueError) as exc:
            result.notes.append(f"analysis failed: {exc}")
        return result

    def _top_bytes_from_counter(self, counts: Counter, total: int) -> List[Dict[str, Any]]:
        if not counts or total == 0:
            return []

        items = counts.most_common(self.max_top_bytes)

        result: List[Dict[str, Any]] = []
        for byte_value, count in items:
            char_repr = self._byte_to_char(byte_value)
            result.append(
                {
                    "byte": byte_value,
                    "hex": f"0x{byte_value:02x}",
                    "char": char_repr,
                    "count": count,
                    "ratio": round(count / total, 6),
                }
            )
        return result

    def _byte_to_char(self, byte_value: int) -> str:
        if 32 <= byte_value <= 126:
            return chr(byte_value)
        elif byte_value == 9:
            return "\\t"
        elif byte_value == 10:
            return "\\n"
        elif byte_value == 13:
            return "\\r"
        elif byte_value == 0:
            return "\\x00"
        else:
            return f"\\x{byte_value:02x}"

    def _add_notes(self, notes: List[str], size: int, entropy: float, null_byte_ratio: float, is_binary: bool, data: Optional[bytes]) -> None:
        if size == 0:
            notes.append("empty file")
            return
        
        if entropy >= 7.9:
            notes.append("very high entropy (possible compression/encryption)")
        elif entropy <= 1.0:
            notes.append("very low entropy (highly repetitive)")
        elif 1.0 < entropy < 3.0:
            notes.append("low entropy (structured data)")
        elif 6.0 < entropy < 7.9:
            notes.append("high entropy (random-like)")
        
        if null_byte_ratio > 0.01:
            notes.append("contains notable null bytes")
        elif 0.005 < null_byte_ratio <= 0.01:
            notes.append("contains moderate null bytes")
        
        if is_binary:
            notes.append("binary-like content")
        else:
            notes.append("text-like content")
        
        if data is not None and len(data) >= 4:
            if data[:2] == b'\x1f\x8b':
                notes.append("gzip compressed content detected")
            elif data[:4] == b'PK\x03\x04':
                notes.append("ZIP archive detected")
            elif data[:4] == b'%PDF':
                notes.append("PDF document detected")
            elif data[:8] == b'\x89PNG\r\n\x1a\n':
                notes.append("PNG image detected")
            elif data[:2] == b'\xff\xd8':
                notes.append("JPEG image detected")
            elif data[:4] == b'RIFF':
                notes.append("RIFF container detected")
            elif data[:4] == b'OggS':
                notes.append("Ogg container detected")
            elif data[:5] == b'%!PS':
                notes.append("PostScript document detected")
            elif data[:4] == b'\x7fELF':
                notes.append("ELF executable detected")


def format_size(num_bytes: int, binary_units: bool = True) -> str:
    if num_bytes == 0:
        return "0 B"
    
    if binary_units:
        units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]
        divisor = 1024.0
    else:
        units = ["B", "KB", "MB", "GB", "TB", "PB"]
        divisor = 1000.0
    
    value = float(num_bytes)
    
    for unit in units:
        if value < divisor or unit == units[-1]:
            return f"{value:.2f} {unit}"
        value /= divisor
    
    return f"{num_bytes} B"


def print_report(report: FileReport, show_chunks: bool = False, verbose: bool = False, max_chunks: int = 100) -> None:
    print("FILESCAN 2.0 | FILE STRUCTURE OBSERVATORY")
    print("=" * 64)
    print(f"Path:               {report.path!r}")
    print(f"Exists:             {report.exists}")

    if not report.exists:
        if report.notes:
            print(f"Notes:              {', '.join(report.notes)}")
        return

    print(f"Size:               {report.size} bytes ({format_size(report.size)})")
    if report.entropy is not None:
        filled = round(report.entropy * 4)
        print("Entropy profile:    " + "█" * filled + "░" * (32 - filled))
    
    if report.sha256:
        print(f"SHA256:             {report.sha256}")
    else:
        print(f"SHA256:             N/A")
    
    if report.mime_type:
        print(f"MIME type:          {report.mime_type}")
    
    binary_status = "unknown"
    if report.is_binary is not None:
        binary_status = "yes" if report.is_binary else "no"
    print(f"Binary guess:       {binary_status}")
    
    if report.entropy is not None:
        print(f"Entropy:            {report.entropy:.4f} / 8.0")
    else:
        print(f"Entropy:            N/A")
    
    if report.unique_bytes is not None:
        print(f"Unique bytes:       {report.unique_bytes} / 256")
    else:
        print(f"Unique bytes:       N/A")
    
    if report.printable_ratio is not None:
        print(f"Printable ratio:    {report.printable_ratio:.4f}")
    else:
        print(f"Printable ratio:    N/A")
    
    if report.null_byte_ratio is not None:
        print(f"Null byte ratio:    {report.null_byte_ratio:.4f}")
    else:
        print(f"Null byte ratio:    N/A")
    
    if report.longest_byte_run is not None:
        print(f"Longest byte run:   {report.longest_byte_run}")

    if report.line_count is not None:
        print(f"Line count:         {report.line_count}")
        print(f"Empty lines:        {report.empty_line_count}")
        if report.avg_line_length is not None:
            print(f"Avg line length:    {report.avg_line_length:.2f}")

    if report.notes:
        notes_str = ', '.join(report.notes[:5])
        if len(report.notes) > 5:
            notes_str += f" and {len(report.notes) - 5} more"
        print(f"Notes:              {notes_str}")

    if report.top_bytes:
        print("\nTop bytes:")
        for item in report.top_bytes:
            char_display = f"'{item['char']}'" if len(item['char']) == 1 else item['char']
            print(
                f"  {item['hex']:>4} ({char_display:>4})  "
                f"count={item['count']:>8}  "
                f"ratio={item['ratio']:.6f}"
            )

    if show_chunks and report.chunk_entropy:
        print("\nChunk entropy analysis:")
        
        chunk_stats = [c.entropy for c in report.chunk_entropy]
        if chunk_stats:
            min_entropy = min(chunk_stats)
            max_entropy = max(chunk_stats)
            avg_entropy = sum(chunk_stats) / len(chunk_stats)
            print(f"  Range: {min_entropy:.4f} - {max_entropy:.4f}, Average: {avg_entropy:.4f}")
            print()
        
        max_display = max_chunks if verbose else min(max_chunks, 20)
        display_chunks = report.chunk_entropy[:max_display]
        
        for chunk in display_chunks:
            bar_length = int(chunk.entropy * 4)
            bar = "█" * bar_length + "░" * (32 - bar_length)
            print(
                f"  offset={chunk.offset:>10}  "
                f"size={chunk.size:>6}  "
                f"entropy={chunk.entropy:.4f}  {bar}"
            )
        
        if len(report.chunk_entropy) > max_display:
            print(f"  ... and {len(report.chunk_entropy) - max_display} more chunks")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan file entropy and structural characteristics",
        epilog="""
Examples:
  %(prog)s document.pdf
  %(prog)s --json large_file.bin
  %(prog)s --show-chunks --verbose encrypted.dat
  %(prog)s --chunk-size 8192 --top-bytes 8 binary.bin

Exit codes:
  0 - Success, file analyzed
  1 - Error (permission, IO, etc.)
  2 - File does not exist
  3 - Analysis incomplete (partial results)
        """
    )
    parser.add_argument("path", help="Path to file")
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=4096,
        help="Chunk size for entropy scan (default: 4096)",
    )
    parser.add_argument(
        "--top-bytes",
        type=int,
        default=16,
        help="Number of top bytes to display (default: 16)",
    )
    parser.add_argument(
        "--stream-threshold",
        type=int,
        default=100 * 1024 * 1024,
        help="Threshold in bytes for streaming mode (default: 100MB)",
    )
    parser.add_argument(
        "--no-follow-symlinks",
        action="store_true",
        help="Do not follow symbolic links",
    )
    parser.add_argument(
        "--show-chunks",
        action="store_true",
        help="Show per-chunk entropy results",
    )
    parser.add_argument(
        "--max-chunks",
        type=int,
        default=100,
        help="Maximum number of chunks to display (default: 100)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show more detailed output",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON",
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress non-critical output",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        scanner = FileStructureScanner(
            chunk_size=args.chunk_size,
            max_top_bytes=args.top_bytes,
            stream_threshold=args.stream_threshold,
            follow_symlinks=not args.no_follow_symlinks,
        )
        report = scanner.scan(args.path)

        if args.json:
            payload = asdict(report)
            print(json.dumps(payload, indent=2))
        elif not args.quiet:
            print_report(
                report,
                show_chunks=args.show_chunks,
                verbose=args.verbose,
                max_chunks=args.max_chunks
            )

        if not report.exists:
            return 2
        elif report.sha256 is None:
            return 3
        elif report.notes and any("error" in note.lower() or "failed" in note.lower() for note in report.notes):
            return 1
        else:
            return 0
            
    except KeyboardInterrupt:
        if not args.quiet:
            print("Interrupted", file=sys.stderr)
        return 130
    except PermissionError as exc:
        if not args.quiet:
            print(f"Permission denied: {exc}", file=sys.stderr)
        return 1
    except MemoryError:
        if not args.quiet:
            print("Memory error: file too large for available memory", file=sys.stderr)
        return 1
    except ValueError as exc:
        if not args.quiet:
            print(f"Invalid argument: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        if not args.quiet:
            print(f"Error: {exc}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1



import stat
import struct
import zlib
import fnmatch
import datetime

SIGNATURES = (
    (0, b"\x7fELF", "ELF executable or shared object"),
    (0, b"MZ", "DOS/PE executable"),
    (0, b"\x1f\x8b\x08", "gzip compressed stream"),
    (0, b"PK\x03\x04", "ZIP archive"),
    (0, b"PK\x05\x06", "empty ZIP archive"),
    (0, b"%PDF-", "PDF document"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image"),
    (0, b"\xff\xd8\xff", "JPEG image"),
    (0, b"GIF87a", "GIF image"),
    (0, b"GIF89a", "GIF image"),
    (0, b"RIFF", "RIFF container"),
    (0, b"OggS", "Ogg multimedia stream"),
    (0, b"SQLite format 3\x00", "SQLite database"),
    (0, b"\x28\xb5\x2f\xfd", "Zstandard stream"),
    (0, b"BZh", "bzip2 stream"),
    (0, b"\xfd7zXZ\x00", "XZ stream"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (0, b"Rar!\x1a\x07", "RAR archive"),
    (0, b"\x00asm", "WebAssembly module"),
    (0, b"\xca\xfe\xba\xbe", "Java class or Mach-O universal binary"),
    (257, b"ustar", "TAR archive"),
    (0, b"\x00\x00\x01\x00", "Windows icon"),
    (0, b"II*\x00", "TIFF little-endian image"),
    (0, b"MM\x00*", "TIFF big-endian image"),
    (0, b"fLaC", "FLAC audio"),
    (0, b"ID3", "MP3 with ID3 metadata"),
    (0, b"\x00\x00\x00\x18ftyp", "ISO base media container"),
)


def detect_signatures(head):
    return [{"offset": offset, "description": description, "signature": signature.hex()}
            for offset, signature, description in SIGNATURES
            if head[offset:offset + len(signature)] == signature]


def read_extended_attributes(path, follow=True):
    result = {}
    if not hasattr(os, "listxattr"):
        return result
    try:
        names = os.listxattr(path, follow_symlinks=follow)
    except (OSError, TypeError):
        return result
    for name in names:
        try:
            value = os.getxattr(path, name, follow_symlinks=follow)
            result[name] = {"length": len(value), "sha256": hashlib.sha256(value).hexdigest(),
                            "preview_hex": None}
        except (OSError, TypeError) as exc:
            result[name] = {"error": str(exc)}
    return result


def file_metadata(path, follow=True):
    st = os.stat(path, follow_symlinks=follow)
    mode = st.st_mode
    kind = ("regular" if stat.S_ISREG(mode) else "directory" if stat.S_ISDIR(mode)
            else "symlink" if stat.S_ISLNK(mode) else "fifo" if stat.S_ISFIFO(mode)
            else "socket" if stat.S_ISSOCK(mode) else "block" if stat.S_ISBLK(mode)
            else "character" if stat.S_ISCHR(mode) else "unknown")
    return {
        "kind": kind, "mode_octal": oct(stat.S_IMODE(mode)),
        "mode_symbolic": stat.filemode(mode), "uid": st.st_uid, "gid": st.st_gid,
        "inode": st.st_ino, "device": st.st_dev, "hardlinks": st.st_nlink,
        "size": st.st_size, "allocated_bytes": getattr(st, "st_blocks", 0) * 512,
        "block_size": getattr(st, "st_blksize", None),
        "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns,
        "atime_ns": st.st_atime_ns,
        "mtime_utc": datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).isoformat(),
        "ctime_utc": datetime.datetime.fromtimestamp(st.st_ctime, datetime.timezone.utc).isoformat(),
        "xattrs": read_extended_attributes(path, follow),
    }


@contextmanager
def open_regular(path, follow=True):
    """Reject special files without blocking on FIFOs; own the descriptor."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    if not follow:
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def fingerprint(info):
    """Metadata used to detect ordinary concurrent modifications."""
    return (info.st_dev, info.st_ino, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def entropy_from_counts(counts, total):
    if total <= 0:
        return 0.0
    return -sum((count / total) * math.log2(count / total)
                for count in counts if count)


class TextMetrics:
    """Incremental UTF-8 decoding with bounded line state; LF/CRLF lines."""

    def __init__(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.valid = True
        self.lines = 0
        self.empty = 0
        self.length = 0
        self.current = 0
        self.nonspace = False
        self.trailing_cr = False
        self.controls = 0
        self.characters = 0

    def consume(self, data, final=False):
        if not self.valid:
            return
        try:
            text = self.decoder.decode(data, final=final)
        except UnicodeDecodeError:
            self.valid = False
            return
        for char in text:
            self.characters += 1
            if not char.isprintable() and char not in "\t\r\n":
                self.controls += 1
            if char == "\n":
                self.finish_line()
            else:
                self.current += 1
                self.nonspace |= not char.isspace()
                self.trailing_cr = char == "\r"
        if final and self.current:
            self.finish_line()

    def finish_line(self):
        self.lines += 1
        self.empty += not self.nonspace
        self.length += self.current - int(self.trailing_cr)
        self.current = 0
        self.nonspace = False
        self.trailing_cr = False

    @property
    def text_like(self):
        return self.valid and self.controls <= self.characters * 0.01


class RunMetrics:
    """Track repeated bytes, including runs crossing block boundaries."""

    def __init__(self):
        self.previous = None
        self.tail = 0
        self.longest = 0

    def consume(self, data):
        for match in re.finditer(rb"(.)\1*", data, re.DOTALL):
            value = match.group(1)
            length = match.end() - match.start()
            if match.start() == 0 and value == self.previous:
                length += self.tail
            self.longest = max(self.longest, length)
            self.previous = value
            self.tail = length


def analyze_stream(stream, block_size=65536, max_blocks=2048,
                   deep=False, do_hash=True):
    """One content pass, bounded retained block records and full statistics."""
    if not 1 <= block_size <= 16 * 1024 * 1024:
        raise ValueError("block size must be between 1 and 16777216")
    if not 0 <= max_blocks <= 100000:
        raise ValueError("invalid block retention limit")
    names = ("sha256", "sha512", "blake2b", "md5") if deep else ("sha256",)
    hashes = {}
    if do_hash:
        for name in names:
            hashes[name] = hashlib.new(name, usedforsecurity=name != "md5")
    counts = Counter()
    text = TextMetrics()
    runs = RunMetrics()
    blocks = []
    total = index = crc = zero_blocks = 0
    mean = variance = 0.0
    highest = lowest = None
    head = b""
    while True:
        data = stream.read(block_size)
        if not data:
            break
        size = len(data)
        head += data[:max(0, 4096 - len(head))]
        local = Counter(data)
        counts.update(local)
        entropy = entropy_from_counts(local.values(), size)
        for algorithm in hashes.values():
            algorithm.update(data)
        if do_hash and deep:
            crc = zlib.crc32(data, crc)
        text.consume(data)
        runs.consume(data)
        zero_blocks += local[0] == size
        record = {
            "index": index, "offset": total, "size": size,
            "entropy": entropy, "null_ratio": local[0] / size,
            "unique_bytes": len(local),
        }
        if deep and do_hash:
            record["sha256"] = hashlib.sha256(data).hexdigest()
            record["compressibility"] = len(zlib.compress(data, 1)) / size
        if highest is None or entropy > highest["entropy"]:
            highest = record
        if lowest is None or entropy < lowest["entropy"]:
            lowest = record
        if len(blocks) < max_blocks:
            blocks.append(record)
        total += size
        index += 1
        delta = entropy - mean
        mean += delta / index
        variance += delta * (entropy - mean)
    text.consume(b"", final=True)
    digests = {name: obj.hexdigest() for name, obj in hashes.items()}
    if do_hash and deep:
        digests["crc32"] = f"{crc:08x}"
    printable = sum(counts[i] for i in (*range(32, 127), 9, 10, 13))
    return {
        "hashes": digests, "counts": counts, "head": head,
        "block_size": block_size, "block_count": index,
        "blocks_retained": len(blocks), "blocks_omitted": index - len(blocks),
        "zero_blocks": zero_blocks, "bytes_processed": total,
        "whole_file_entropy": entropy_from_counts(counts.values(), total),
        "min_entropy_block": lowest, "max_entropy_block": highest,
        "mean_entropy": mean,
        "stddev_entropy": math.sqrt(max(0, variance / index)) if index else 0,
        "blocks": blocks, "longest_run": runs.longest,
        "printable_ratio": printable / total if total else 1.0,
        "null_ratio": counts[0] / total if total else 0.0,
        "text_like": text.text_like, "lines": text.lines,
        "empty_lines": text.empty,
        "average_line_length": text.length / text.lines if text.lines else 0.0,
    }


def inspect_elf(path):
    with open(path, "rb") as stream:
        header = stream.read(64)
    if len(header) < 20 or header[:4] != b"\x7fELF":
        return None
    cls = {1: "ELF32", 2: "ELF64"}.get(header[4], "unknown")
    endian = {1: "little", 2: "big"}.get(header[5], "unknown")
    if endian == "unknown":
        return {"class": cls, "endianness": endian}
    prefix = "<" if endian == "little" else ">"
    return {"class": cls, "endianness": endian, "osabi": header[7],
            "type": struct.unpack_from(prefix + "H", header, 16)[0],
            "machine": struct.unpack_from(prefix + "H", header, 18)[0],
            "version": header[6]}


def inspect_png(path):
    with open(path, "rb") as stream:
        data = stream.read(33)
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        return None
    width, height, depth, color, compression, filtering, interlace = struct.unpack(">IIBBBBB", data[16:29])
    return {"width": width, "height": height, "bit_depth": depth, "color_type": color,
            "compression": compression, "filter": filtering, "interlace": interlace}


def inspect_pdf(path):
    with open(path, "rb") as stream:
        data = stream.read(32)
    if not data.startswith(b"%PDF-"):
        return None
    return {"header": data.splitlines()[0].decode("ascii", "replace")}


def inspect_zip(path):
    import zipfile
    if not zipfile.is_zipfile(path):
        return None
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        return {"entries": len(entries), "compressed_bytes": sum(e.compress_size for e in entries),
                "uncompressed_bytes": sum(e.file_size for e in entries),
                "encrypted_entries": sum(bool(e.flag_bits & 1) for e in entries),
                "names_preview": [e.filename for e in entries[:25]]}


def inspect_structure(path):
    with open(path, "rb") as stream:
        head = stream.read(4096)
    result = {"signatures": detect_signatures(head)}
    for name, fn in (("elf", inspect_elf), ("png", inspect_png),
                     ("pdf", inspect_pdf), ("zip", inspect_zip)):
        try:
            value = fn(path)
            if value is not None:
                result[name] = value
        except (OSError, ValueError, EOFError, RuntimeError) as exc:
            result[name + "_error"] = str(exc)
    return result


def sparse_extents(path, max_extents=4096):
    if not hasattr(os, "SEEK_HOLE") or not hasattr(os, "SEEK_DATA"):
        return {"supported": False, "reason": "SEEK_HOLE/SEEK_DATA unavailable"}
    extents = []
    fd = os.open(path, os.O_RDONLY)
    try:
        size = os.fstat(fd).st_size
        offset = 0
        while offset < size and len(extents) < max_extents:
            try:
                data_offset = os.lseek(fd, offset, os.SEEK_DATA)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    extents.append({"kind": "hole", "start": offset, "end": size})
                    offset = size
                    break
                raise
            if data_offset > offset:
                extents.append({"kind": "hole", "start": offset, "end": data_offset})
            if len(extents) >= max_extents:
                offset = data_offset
                break
            try:
                hole_offset = os.lseek(fd, data_offset, os.SEEK_HOLE)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    hole_offset = size
                else:
                    raise
            hole_offset = min(hole_offset, size)
            extents.append({"kind": "data", "start": data_offset, "end": hole_offset})
            if hole_offset <= offset:
                break
            offset = hole_offset
        return {"supported": True, "extents": extents, "truncated": offset < size,
                "hole_bytes": sum(x["end"] - x["start"] for x in extents if x["kind"] == "hole")}
    except OSError as exc:
        return {"supported": False, "reason": str(exc)}
    finally:
        os.close(fd)


def deep_audit(path, block_size=65536, max_blocks=2048,
               do_hash=True, do_sparse=True):
    with open_regular(path) as stream:
        before = os.fstat(stream.fileno())
        descriptor_path = f"/proc/self/fd/{stream.fileno()}"
        metadata = file_metadata(descriptor_path)
        metrics = analyze_stream(stream, block_size, max_blocks, True, do_hash)
        result = {"path": path, "metadata": metadata,
                  "structure": inspect_structure(descriptor_path)}
        result["hashes"] = metrics.pop("hashes")
        metrics.pop("head")
        result["blocks"] = metrics
        if do_sparse:
            result["sparse"] = sparse_extents(descriptor_path)
        result["stable"] = (fingerprint(before) == fingerprint(os.fstat(stream.fileno()))
                            and metrics["bytes_processed"] == before.st_size)
        return result


def compare_files(left, right, block_size=65536, max_differences=64):
    if block_size < 1 or max_differences < 0:
        raise ValueError("invalid comparison limits")
    a = file_metadata(left)
    b = file_metadata(right)
    if a["kind"] != "regular" or b["kind"] != "regular":
        raise ValueError("comparison requires two regular files")
    differences = []
    different_blocks = 0
    compared_blocks = 0
    first_difference = None
    with open_regular(left) as lf, open_regular(right) as rf:
        before_left = fingerprint(os.fstat(lf.fileno()))
        before_right = fingerprint(os.fstat(rf.fileno()))
        while True:
            x = lf.read(block_size)
            y = rf.read(block_size)
            if not x and not y:
                break
            if x != y:
                different_blocks += 1
                if first_difference is None:
                    for j in range(min(len(x), len(y))):
                        if x[j] != y[j]:
                            first_difference = compared_blocks * block_size + j
                            break
                    if first_difference is None:
                        first_difference = compared_blocks * block_size + min(len(x), len(y))
                if len(differences) < max_differences:
                    differences.append({"block": compared_blocks,
                                        "offset": compared_blocks * block_size,
                                        "left_sha256": hashlib.sha256(x).hexdigest(),
                                        "right_sha256": hashlib.sha256(y).hexdigest(),
                                        "left_size": len(x), "right_size": len(y)})
            compared_blocks += 1
        stable = (before_left == fingerprint(os.fstat(lf.fileno())) and
                  before_right == fingerprint(os.fstat(rf.fileno())))
    return {"stable": stable, "left": left, "right": right, "left_size": a["size"],
            "right_size": b["size"], "identical": different_blocks == 0,
            "compared_blocks": compared_blocks, "different_blocks": different_blocks,
            "first_difference_offset": first_difference,
            "differences_retained": differences, "differences_omitted": different_blocks - len(differences)}


def directory_inventory(root, pattern="*", max_files=10000, follow_symlinks=False):
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise ValueError("inventory root must be a directory")
    entries = []
    failures = []
    total_size = 0
    if max_files < 1:
        raise ValueError("max-files must be positive")
    visited = set()
    def walk_error(exc):
        failures.append({"path": exc.filename, "error": str(exc)})
    for current, dirs, names in os.walk(root, followlinks=follow_symlinks, onerror=walk_error):
        try:
            info = os.stat(current)
            identity = (info.st_dev, info.st_ino)
        except OSError as exc:
            walk_error(exc)
            dirs[:] = []
            continue
        if identity in visited:
            dirs[:] = []
            continue
        visited.add(identity)
        dirs.sort()
        names.sort()
        if not follow_symlinks:
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(current, d))]
        for name in names:
            if not fnmatch.fnmatch(name, pattern):
                continue
            path = os.path.join(current, name)
            try:
                if not os.path.isfile(path) or (os.path.islink(path) and not follow_symlinks):
                    continue
                meta = file_metadata(path)
                entries.append({"path": os.path.relpath(path, root), "size": meta["size"],
                                "mtime_ns": meta["mtime_ns"], "mode": meta["mode_octal"],
                                "inode": meta["inode"]})
                total_size += meta["size"]
            except OSError as exc:
                failures.append({"path": path, "error": str(exc)})
            if len(entries) >= max_files:
                return {"root": root, "entries": entries, "total_size": total_size,
                        "failures": failures, "truncated": True}
    return {"root": root, "entries": entries, "total_size": total_size,
            "failures": failures, "truncated": False}


def advanced_main(argv):
    parser = argparse.ArgumentParser(prog="file-structure-scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="Deep forensic analysis of one file")
    audit.add_argument("path")
    audit.add_argument("--block-size", type=int, default=65536)
    audit.add_argument("--max-blocks", type=int, default=2048)
    audit.add_argument("--no-hash", action="store_true")
    audit.add_argument("--no-sparse", action="store_true")
    comp = sub.add_parser("compare", help="Bytewise block comparison of two files")
    comp.add_argument("left")
    comp.add_argument("right")
    comp.add_argument("--block-size", type=int, default=65536)
    comp.add_argument("--max-differences", type=int, default=64)
    inv = sub.add_parser("inventory", help="Bounded directory inventory")
    inv.add_argument("directory")
    inv.add_argument("--pattern", default="*")
    inv.add_argument("--max-files", type=int, default=10000)
    inv.add_argument("--follow-symlinks", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            result = deep_audit(args.path, args.block_size, args.max_blocks,
                                not args.no_hash, not args.no_sparse)
        elif args.command == "compare":
            result = compare_files(args.left, args.right, args.block_size, args.max_differences)
        else:
            result = directory_inventory(args.directory, args.pattern, args.max_files, args.follow_symlinks)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 3 if result.get("stable") is False else 0
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


class ScannerTests(unittest.TestCase):
    """Regression tests using isolated temporary files."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def fixture(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return str(path)

    def test_empty(self):
        report = FileStructureScanner().scan(self.fixture("empty", b""))
        self.assertEqual(report.entropy, 0)
        self.assertEqual(report.longest_byte_run, 0)
        self.assertEqual(report.sha256, hashlib.sha256(b"").hexdigest())

    def test_run_boundary(self):
        path = self.fixture("run", b"abbbbbc")
        report = FileStructureScanner(chunk_size=2).scan(path)
        self.assertEqual(report.longest_byte_run, 5)

    def test_unicode(self):
        path = self.fixture("text", "Žalia\n世界\n\n".encode())
        report = FileStructureScanner(chunk_size=2).scan(path)
        self.assertFalse(report.is_binary)
        self.assertEqual(report.line_count, 3)
        self.assertEqual(report.empty_line_count, 1)

    def test_uniform_entropy(self):
        path = self.fixture("uniform", bytes(range(256)))
        report = FileStructureScanner().scan(path)
        self.assertAlmostEqual(report.entropy, 8)
        self.assertEqual(report.unique_bytes, 256)

    def test_missing(self):
        report = FileStructureScanner().scan(str(self.root / "missing"))
        self.assertFalse(report.exists)

    def test_fifo(self):
        path = self.root / "fifo"
        os.mkfifo(path)
        report = FileStructureScanner().scan(str(path))
        self.assertIsNone(report.sha256)

    def test_symlink(self):
        path = self.fixture("target", b"abc")
        link = self.root / "link"
        link.symlink_to(path)
        report = FileStructureScanner(follow_symlinks=False).scan(str(link))
        self.assertIsNone(report.sha256)

    def test_audit(self):
        data = b"abc" * 100
        result = deep_audit(self.fixture("audit", data), 16, 2)
        self.assertTrue(result["stable"])
        self.assertEqual(result["hashes"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["blocks"]["blocks_retained"], 2)
        self.assertEqual(result["blocks"]["block_count"], 19)

    def test_compare(self):
        left = self.fixture("left", b"abcd")
        right = self.fixture("right", b"abcde")
        result = compare_files(left, right, 2)
        self.assertEqual(result["first_difference_offset"], 4)
        self.assertFalse(result["identical"])
        self.assertTrue(result["stable"])

    def test_inventory_cycle(self):
        self.fixture("file", b"a")
        (self.root / "loop").symlink_to(self.root, target_is_directory=True)
        result = directory_inventory(str(self.root), follow_symlinks=True)
        self.assertEqual(len(result["entries"]), 1)


def run_tests():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ScannerTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        raise SystemExit(run_tests())
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        del sys.argv[1]
    if len(sys.argv) > 1 and sys.argv[1] in ("audit", "compare", "inventory"):
        raise SystemExit(advanced_main(sys.argv[1:]))
    raise SystemExit(main())
