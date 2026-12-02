"""S6: mypy's type for embit.networks.NETWORKS (dict[str, dict[str, object]]).
Run: MYPYPATH=src .venv/bin/mypy hardening-notes/scratch/s6/probes/reveal_networks.py"""

from embit.networks import NETWORKS

reveal_type(NETWORKS)
reveal_type(NETWORKS["main"]["xprv"])
