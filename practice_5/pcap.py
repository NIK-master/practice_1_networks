from __future__ import annotations

from pathlib import Path
import struct
from typing import BinaryIO

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_SNAPLEN = 65535
LINKTYPE_ETHERNET = 1


class PcapWriter:
    def __init__(self, path: str | Path) -> None:
        self._file: BinaryIO = open(path, "wb")
        self._write_global_header()

    def _write_global_header(self) -> None:
        header = struct.pack(
            "<IHHiIII",
            PCAP_MAGIC,
            PCAP_VERSION_MAJOR,
            PCAP_VERSION_MINOR,
            0,
            0,
            PCAP_SNAPLEN,
            LINKTYPE_ETHERNET,
        )
        self._file.write(header)
        self._file.flush()

    def write_packet(self, timestamp: float, raw: bytes) -> None:
        ts_sec = int(timestamp)
        ts_usec = int((timestamp - ts_sec) * 1_000_000)
        length = len(raw)
        rec_header = struct.pack("<IIII", ts_sec, ts_usec, length, length)
        self._file.write(rec_header)
        self._file.write(raw)

    def close(self) -> None:
        if not self._file.closed:
            self._file.flush()
            self._file.close()

    def __enter__(self) -> PcapWriter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()