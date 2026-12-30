"""Create an *exclusive new* sparse QEMU disk with one synthetic MD signature.

There are no arguments or device handles. This models a single inactive
RAID1 member, not a working array. Field offsets follow mdp_superblock_1
in https://github.com/torvalds/linux/blob/v6.12/include/uapi/linux/raid/md_p.h
"""
import os
from pathlib import Path
import struct
import sys


def header(start):
    b = bytearray(260)
    size = (24 * 2**30) // 512 - start - 2048
    struct.pack_into("<II", b, 0, 0xa92b4efc, 1)
    struct.pack_into("<16s32sQIIQII", b, 16, b"LAB-md-set-id-01", b"zslm-lab:archive",
                     1700000000, 1, 0, size, 0, 2)
    struct.pack_into("<QQQ", b, 128, 2048, size, 8)
    struct.pack_into("<16s", b, 168, b"LAB-md-dev-id-01")
    struct.pack_into("<QQQII", b, 192, 1700000000, 1, 2**64-1, 0, 2)
    struct.pack_into("<HH", b, 256, 0, 1)
    total = sum(struct.unpack("<65I", b))
    struct.pack_into("<I", b, 216, ((total >> 32) + (total & 0xffffffff)) & 0xffffffff)
    return b


if __name__ == "__main__":
    here = Path.cwd().stat()
    fixture = os.environ.get("ZSLMNAS_VM_MD_FIXTURE")
    if (len(sys.argv) != 1 or os.getuid() == 0 or here.st_uid != os.getuid() or
            here.st_mode & 0o077 or fixture not in ("1", "partition") or
            Path("storage").read_text().strip() not in ("virtio 0", "nvme 0", "sata 0", "scsi 0")):
        raise SystemExit("only a new, private installer lab is permitted")
    os.umask(0o077)
    with open("disk.img", "xb") as f:
        f.truncate(24 * 2**30)
        start = 0
        if fixture == "partition":
            # Entry 2 overlaps the *number* of the future EFI partition.
            # Keep its initial location distinct from installer filesystems.
            start = 2048
            mbr = bytearray(512)
            struct.pack_into("<B3xB3xII", mbr, 446+16, 0, 0xfd, start, 24*2**21-start)
            mbr[510:] = b"\x55\xaa"
            f.write(mbr)
        f.seek(start*512 + 4096)
        f.write(header(start))
