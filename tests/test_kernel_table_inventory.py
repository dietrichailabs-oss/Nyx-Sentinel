"""Fabricated wire fixtures, separate from actual isolated kernel smoke."""
import socket
import struct
import unittest
from native.linux.kernel_table_inventory import (Dump, HDR, ATTR, NEWTABLE,
    KernelInventoryError, align)
from native.linux.table_inventory import TableIdentity

SEQ, PORT = 5, 37


def attr(kind, data):
    n = 4 + len(data)
    return ATTR.pack(n, kind) + data + b'\0' * (align(n)-n)


def msg(kind, payload, flags=2, seq=SEQ, port=PORT):
    n = 16 + len(payload)
    return HDR.pack(n, kind, flags, seq, port) + payload + b'\0' * (align(n)-n)


def table(name=b'nyx_sentinel_0000000000000001\0', handle=7):
    return msg(NEWTABLE, b'\1\0\0\0' + attr(1,name) + attr(4,struct.pack('!Q',handle)))


def done(status=0):
    return msg(3, struct.pack('=i',status))


class KernelDumpTests(unittest.TestCase):
    def test_empty(self):
        d=Dump(SEQ,PORT); d.feed(done(),(0,0)); self.assertEqual(d.result(),())

    def test_identity_across_datagrams(self):
        d=Dump(SEQ,PORT); d.feed(table(),(0,0)); d.feed(done(),(0,0))
        self.assertEqual(d.result(),(TableIdentity('inet','nyx_sentinel_0000000000000001',7),))

    def test_multiple_in_one_datagram(self):
        d=Dump(SEQ,PORT); d.feed(table()+table(b'another\0',8)+done(),(0,0))
        self.assertEqual(len(d.result()),2)

    def test_incomplete(self):
        d=Dump(SEQ,PORT); d.feed(table(),(0,0))
        with self.assertRaises(KernelInventoryError): d.result()

    def test_bad_framing(self):
        for wire in (b'\0',done()[:-1],msg(3,b'\0'*4,seq=SEQ+1),msg(3,b'\0'*4,port=PORT+1),done()+done()):
            with self.subTest(wire=wire), self.assertRaises(KernelInventoryError): Dump(SEQ,PORT).feed(wire,(0,0))

    def test_dump_errors(self):
        for wire in (done(-4),msg(3,b'\0'*4,flags=0x12),msg(3,b'\0'*4,flags=0x22),msg(2,b'\0'*4,flags=0),msg(4,b'\0'*4)):
            with self.subTest(wire=wire), self.assertRaises(KernelInventoryError): Dump(SEQ,PORT).feed(wire,(0,0))

    def test_untrusted_or_truncated(self):
        for sender,flags in (((5,0),0),((0,1),0),((0,0),socket.MSG_TRUNC),((0,0),socket.MSG_CTRUNC)):
            with self.subTest(sender=sender,flags=flags), self.assertRaises(KernelInventoryError): Dump(SEQ,PORT).feed(done(),sender,flags)

    def test_duplicate_identity(self):
        for wire in (table()+table(b'other\0',7),table()+table(handle=8)):
            with self.subTest(wire=wire), self.assertRaises(KernelInventoryError): Dump(SEQ,PORT).feed(wire,(0,0))

    def test_invalid_identity(self):
        for wire in (table(b'bad'),table(b'bad\0name\0'),table(b'\xff\0'),table(handle=0),msg(NEWTABLE,b'\1\0\0\0'+attr(1,b'a\0')),msg(NEWTABLE,b'\1\0\0\0'+attr(1,b'a\0')+attr(1,b'b\0')+attr(4,b'\0'*8))):
            with self.subTest(wire=wire), self.assertRaises(KernelInventoryError): Dump(SEQ,PORT).feed(wire,(0,0))

if __name__ == '__main__': unittest.main()
