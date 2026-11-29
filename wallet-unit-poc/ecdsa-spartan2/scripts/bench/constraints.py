#!/usr/bin/env python3
"""Read the r1cs header of a circom circuit."""
import os
import struct


def parse_header(path):
    """Counts from the header section of a circom r1cs file."""
    with open(path, "rb") as f:
        if f.read(4) != b"r1cs":
            raise ValueError(f"{path}: not an r1cs file")
        _version, n_sections = struct.unpack("<II", f.read(8))
        for _ in range(n_sections):
            sec_type, sec_size = struct.unpack("<IQ", f.read(12))
            if sec_type != 1:
                f.seek(sec_size, os.SEEK_CUR)
                continue
            (field_size,) = struct.unpack("<I", f.read(4))
            f.seek(field_size, os.SEEK_CUR)
            wires, pub_out, pub_in, prv_in, labels, cons = struct.unpack("<IIIIQI", f.read(28))
            return {
                "constraints": cons,
                "wires": wires,
                "outputs": pub_out,
                "public_inputs": pub_in,
                "private_inputs": prv_in,
                "labels": labels,
            }
    raise ValueError(f"{path}: no header section")
