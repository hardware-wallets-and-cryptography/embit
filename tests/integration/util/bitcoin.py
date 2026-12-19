import subprocess
import os
import time
import signal
import shutil
import requests
from .rpc import BitcoinRPC, RpcError


class Bitcoind:
    datadir = os.path.abspath("./chain/bitcoin")
    rpcport = 18778
    port = 18779
    rpcuser = "bitcoin"
    rpcpassword = "secret"
    name = "Bitcoin Core"
    retry_count = 10
    binary = "bitcoind"
    # seconds to wait for the RPC server after launch
    startup_timeout = 60

    def __init__(self):
        self._rpc = None
        self._address = None

    @property
    def address(self):
        if self._address is None:
            self._address = self.rpc.getnewaddress(wallet="")
        return self._address

    @property
    def cmd(self):
        # -deprecatedrpc=create_bdb: Bitcoin Core 26 to 29 create legacy (BDB)
        # wallets, which test_psbt's importmulti needs, only with this flag.
        # Bitcoin Core 30 removed legacy wallets (hardening-notes/dep_bitcoind.md).
        return f"{self.binary} -datadir={self.datadir} -regtest -fallbackfee=0.0001 -rpcuser={self.rpcuser} -rpcpassword={self.rpcpassword} -rpcport={self.rpcport} -port={self.port} -deprecatedrpc=create_bdb"

    @property
    def rpc(self):
        if self._rpc is None:
            self._rpc = BitcoinRPC(self.rpcuser, self.rpcpassword, port=self.rpcport)
        return self._rpc

    def wallet(self, wname=""):
        return self.rpc.wallet(wname)

    def start(self):
        print(f"Starting {self.name} in regtest mode with datadir {self.datadir}")
        try:
            shutil.rmtree(self.datadir)
        except:
            pass
        try:
            os.makedirs(self.datadir)
        except:
            pass
        # The daemon logs to stdout too (-printtoconsole defaults to on without
        # -daemon). Nothing reads a PIPE here, so once it fills the daemon
        # blocks mid-RPC; its log is still in <datadir>/regtest/debug.log.
        self.proc = subprocess.Popen(
            self.cmd, stdout=subprocess.DEVNULL, shell=True, preexec_fn=os.setsid
        )
        self.wait_for_rpc()
        self.get_coins()

    def wait_for_rpc(self):
        """Wait until the RPC server answers; a fixed sleep raced slow launches.

        Raises if the daemon exits first (a daemon that dies at launch otherwise
        shows up as "connection refused") or does not answer in time.
        """
        deadline = time.time() + self.startup_timeout
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"{self.binary} exited right after starting (exit code "
                    f"{self.proc.returncode}; 127 means {self.binary} is not on "
                    f"PATH, 137 means it was killed, which macOS does to "
                    f"unsigned arm64 binaries). Command: {self.cmd}"
                )
            try:
                self.rpc.getblockcount()
                return
            except (requests.exceptions.ConnectionError, RpcError):
                # not listening yet, or warming up (RPC error -28)
                if time.time() > deadline:
                    raise RuntimeError(
                        f"{self.name} RPC on port {self.rpcport} did not answer "
                        f"within {self.startup_timeout} s; see {self.datadir}"
                    )
                time.sleep(0.5)

    def get_coins(self):
        # create default wallet
        if "" not in self.rpc.listwallets():
            self.rpc.createwallet("")
        self.mine(101)
        assert self.rpc.getbalance(wallet="") > 0

    def mine(self, n=1):
        self.rpc.generatetoaddress(n, self.address)

    def stop(self):
        # run_tests.py stops every daemon in `finally`, also one that never started
        if getattr(self, "proc", None) is None:
            return
        print(f"Shutting down {self.name}")
        try:
            # Send the signal to all the process groups
            os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            return  # already exited
        self.proc = None
        time.sleep(3)
        for i in range(self.retry_count):
            try:
                # shutil.rmtree(self.datadir)
                return
            except Exception as e:
                print(f"Exception: {e}")
                print(f"Retrying in 1 second... {i}/{retry_count}")
                time.sleep(1)


daemon = Bitcoind()
