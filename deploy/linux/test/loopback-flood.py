"""Opens TCP connections to closed ports of THIS machine (127.0.0.1) as fast
as it can, for SECONDS seconds: each is a SYN and a reset on the loopback
interface. It cannot reach any other machine: the address is fixed.

    python3 loopback-flood.py SECONDS

Run several at once for more load, with Flagman watching "lo".
"""
import socket
import sys
import time

end = time.time() + float(sys.argv[1])
count = 0
while time.time() < end:
    for port in range(20000, 21000):
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", port))
        except OSError:
            pass
        finally:
            s.close()
        count += 1
print(count)
