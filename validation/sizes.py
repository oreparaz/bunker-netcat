"""Opt-in record interoperability check. Fixed public inputs and pipes only."""
from interop import Chain, match


def main():
    rx = Chain(bytes(range(64)), 0)
    tx = Chain(bytes(range(64, 128)), 1)
    data = bytes(range(256)) * 256
    reverse = data[::-1]
    for n in range(1, 65405):
        match(rx.transfer(False, 0, n, b""), data[:n], "Go payload")
        tx.transfer(True, 0, n, reverse[:n])
    match(rx.transfer(False, 1, 0, b""), b"", "Go EOF")
    tx.transfer(True, 1, 0, b"")
    rx.transfer(False, 3, 0, b"")
    tx.transfer(True, 3, 0, b"")


if __name__ == "__main__":
    main()
