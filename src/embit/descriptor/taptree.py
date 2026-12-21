from .errors import MiniscriptError
from .base import DescriptorBase
from .miniscript import Miniscript, _ScriptSize
from ..hashes import tagged_hash
from ..script import Script

# BIP341: a control block holds at most 128 hashes, so no leaf is deeper
MAX_TAPTREE_DEPTH = 128
# Bitcoin Core's MaxScriptSize() for Tapscript miniscript. Consensus doesn't
# limit leaf scripts, so Core keeps each one small enough that spending it with
# the largest witness stays within MAX_STANDARD_TX_WEIGHT: 400000 minus
# TX_BODY_LEEWAY_WEIGHT (378) and MAX_TAPSCRIPT_SAT_SIZE (70135), less the
# 5-byte CompactSize of the result.
MAX_TAPSCRIPT_SIZE = 329482


class TapLeaf(DescriptorBase):
    def __init__(self, miniscript=None, version=0xC0):
        if miniscript is not None:
            # the same checks Descriptor runs on wsh() miniscript
            miniscript.verify()
            if miniscript.type != "B":
                raise MiniscriptError("Taproot leaf miniscript should be 'B'")
        self.miniscript = miniscript
        self.version = version

    def __str__(self):
        return str(self.miniscript)

    @classmethod
    def read_from(cls, s):
        size = _ScriptSize(MAX_TAPSCRIPT_SIZE, "Taproot leaf script")
        leaf = cls(Miniscript.read_from(s, taproot=True, size=size))
        # the compiled size, now that cls() has type-checked the leaf
        size.check(len(leaf.miniscript.compile()))
        return leaf

    def serialize(self):
        if self.miniscript is None:
            return b""
        return bytes([self.version]) + Script(self.miniscript.compile()).serialize()

    @property
    def keys(self):
        return self.miniscript.keys

    def derive(self, *args, **kwargs):
        if self.miniscript is None:
            return type(self)(None, version=self.version)
        return type(self)(
            self.miniscript.derive(*args, **kwargs),
            self.version,
        )

    def branch(self, *args, **kwargs):
        if self.miniscript is None:
            return type(self)(None, version=self.version)
        return type(self)(
            self.miniscript.branch(*args, **kwargs),
            self.version,
        )

    def to_public(self, *args, **kwargs):
        if self.miniscript is None:
            return type(self)(None, version=self.version)
        return type(self)(
            self.miniscript.to_public(*args, **kwargs),
            self.version,
        )


def _tweak_helper(tree):
    # https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#constructing-and-spending-taproot-outputs
    if isinstance(tree, TapTree):
        tree = tree.tree
    if isinstance(tree, TapLeaf):
        # one leaf on this branch
        h = tagged_hash("TapLeaf", tree.serialize())
        return ([(tree, b"")], h)
    left, left_h = _tweak_helper(tree[0])
    right, right_h = _tweak_helper(tree[1])
    ret = [(leaf, c + right_h) for leaf, c in left] + [
        (leaf, c + left_h) for leaf, c in right
    ]
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return (ret, tagged_hash("TapBranch", left_h + right_h))


class TapTree(DescriptorBase):
    def __init__(self, tree=None):
        """tree can be None, TapLeaf or a tuple (taptree, taptree)"""
        self.tree = tree
        # make sure all keys are taproot
        for k in self.keys:
            k.taproot = True

    def __bool__(self):
        return bool(self.tree)

    def tweak(self):
        if self.tree is None:
            return b""
        _, h = _tweak_helper(self.tree)
        return h

    @property
    def keys(self):
        if self.tree is None:
            return []
        if isinstance(self.tree, TapLeaf):
            return self.tree.keys
        left, right = self.tree
        return left.keys + right.keys

    @classmethod
    def read_from(cls, s, depth=0):
        c = s.read(1)
        if len(c) == 0:
            return cls()
        if c == b"{":  # more than one miniscript
            depth += 1
            if depth > MAX_TAPTREE_DEPTH:
                raise MiniscriptError(
                    "Taproot tree is deeper than %d levels" % MAX_TAPTREE_DEPTH
                )
            left = cls.read_from(s, depth=depth)
            c = s.read(1)
            if c == b"}":
                return left
            if c != b",":
                raise MiniscriptError("Invalid taptree syntax: expected ','")
            right = cls.read_from(s, depth=depth)
            if s.read(1) != b"}":
                raise MiniscriptError("Invalid taptree syntax: expected '}'")
            return cls((left, right))
        s.seek(-1, 1)
        ms = TapLeaf.read_from(s)
        return cls(ms)

    def derive(self, *args, **kwargs):
        if self.tree is None:
            return type(self)(None)
        if isinstance(self.tree, TapLeaf):
            return type(self)(self.tree.derive(*args, **kwargs))
        left, right = self.tree
        return type(self)((left.derive(*args, **kwargs), right.derive(*args, **kwargs)))

    def branch(self, *args, **kwargs):
        if self.tree is None:
            return type(self)(None)
        if isinstance(self.tree, TapLeaf):
            return type(self)(self.tree.branch(*args, **kwargs))
        left, right = self.tree
        return type(self)((left.branch(*args, **kwargs), right.branch(*args, **kwargs)))

    def to_public(self, *args, **kwargs):
        if self.tree is None:
            return type(self)(None)
        if isinstance(self.tree, TapLeaf):
            return type(self)(self.tree.to_public(*args, **kwargs))
        left, right = self.tree
        return type(self)(
            (left.to_public(*args, **kwargs), right.to_public(*args, **kwargs))
        )

    def __str__(self):
        if self.tree is None:
            return ""
        if isinstance(self.tree, TapLeaf):
            return str(self.tree)
        left, right = self.tree
        return "{%s,%s}" % (left, right)
