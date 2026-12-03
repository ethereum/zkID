import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import constraints as c

PRIME = (1 << 256) - 1  # value is irrelevant to the parser


def r1cs_bytes(n_wires, n_pub_out, n_pub_in, n_prv_in, n_labels, n_cons, order=(1, 2, 3)):
    header = struct.pack("<I", 32) + PRIME.to_bytes(32, "little")
    header += struct.pack("<IIIIQI", n_wires, n_pub_out, n_pub_in, n_prv_in, n_labels, n_cons)
    bodies = {1: header, 2: b"\x00" * 12, 3: b"\x00" * 8}
    out = b"r1cs" + struct.pack("<II", 1, len(order))
    for t in order:
        out += struct.pack("<IQ", t, len(bodies[t])) + bodies[t]
    return out


class ParseHeader(unittest.TestCase):
    def write(self, data):
        f = tempfile.NamedTemporaryFile(delete=False, suffix=".r1cs")
        f.write(data)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_reads_all_header_fields(self):
        h = c.parse_header(self.write(r1cs_bytes(100, 3, 7, 20, 99, 55)))
        self.assertEqual(h["constraints"], 55)
        self.assertEqual(h["wires"], 100)
        self.assertEqual(h["outputs"], 3)
        self.assertEqual(h["public_inputs"], 7)
        self.assertEqual(h["private_inputs"], 20)
        self.assertEqual(h["labels"], 99)

    def test_header_not_first_section(self):
        h = c.parse_header(self.write(r1cs_bytes(9, 1, 2, 3, 4, 5, order=(3, 2, 1))))
        self.assertEqual(h["constraints"], 5)

    def test_rejects_bad_magic(self):
        with self.assertRaises(ValueError):
            c.parse_header(self.write(b"nope" + b"\x00" * 40))


if __name__ == "__main__":
    unittest.main()
