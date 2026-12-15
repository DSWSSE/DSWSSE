"""Drive both ends of the real wire protocol with a minimal RESP hash fixture."""
import io
import socket
import subprocess
import sys
import time


def bulk(stream):
    header = stream.readline()
    assert header.startswith(b"$")
    data = stream.read(int(header[1:]))
    assert stream.read(2) == b"\r\n"
    return data


def serve(stream, ack_delay_ms):
    table = {}
    waiting_for_write = False
    session = None
    while line := stream.readline():
        assert line.startswith(b"*")
        op, key, *args = [bulk(stream) for _ in range(int(line[1:]))]
        if session is None:
            assert key.startswith(b"dswsse:session:")
            session = key
        assert key == session
        if op == b"HMGET":
            answer = b"*%d\r\n" % len(args)
            answer += b"".join(b"$1052\r\n" + table[a] + b"\r\n" for a in args)
        elif op == b"HSET":
            assert len(args) % 2 == 0
            for field, data in zip(args[::2], args[1::2]):
                assert len(field) == 16 and len(data) == 1052 and field not in table
                table[field] = data
            # Delay only the first HSET reply after reads, never setup.
            if waiting_for_write:
                time.sleep(ack_delay_ms / 1000)
                waiting_for_write = False
            answer = b":%d\r\n" % (len(args)//2)
        elif op == b"HDEL":
            waiting_for_write = True
            for field in args:
                del table[field]
            answer = b":%d\r\n" % len(args)
        else:
            assert op == b"DEL" and len(table) == 900
            stream.write(b":1\r\n")
            stream.flush()
            return
        stream.write(answer)
        stream.flush()
    raise RuntimeError("Missing session cleanup")


ack_delay_ms = 30
reader, writer = socket.socketpair()
with reader, writer, subprocess.Popen([sys.argv[1], str(writer.fileno()), str(ack_delay_ms)], pass_fds=[writer.fileno()]) as child:
    writer.close()
    try:
        with io.BufferedRWPair(io.FileIO(reader.fileno(), "r", closefd=False),
                               io.FileIO(reader.fileno(), "w", closefd=False)) as stream:
            serve(stream, ack_delay_ms)
        assert child.wait(timeout=10) == 0
    finally:
        if child.poll() is None:
            child.terminate()
print("Document protocol and hiredis RESP fixture passed")
