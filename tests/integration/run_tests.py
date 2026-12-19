# this should run with python3
import sys

if sys.implementation.name == "micropython":
    print("This file should run with python3, not micropython!")
    sys.exit(1)

from util.bitcoin import daemon as bitcoind
import unittest
import time


def main():
    try:
        bitcoind.start()
        unittest.main("tests")
        time.sleep(10)
    finally:
        bitcoind.stop()


if __name__ == "__main__":
    main()
