"""S5: the new regression test must fail when the fix is broken."""

import io, sys, importlib.util, unittest

sys.path.insert(0, "tests")
spec = importlib.util.spec_from_file_location(
    "tests.test_parsing", "tests/tests/test_parsing.py", submodule_search_locations=None
)
import tests  # package

mod = importlib.import_module("tests.test_parsing")
from embit.descriptor import miniscript as M


def run():
    suite = unittest.TestSuite(
        [mod.ParsingTest("test_script_size_is_bounded_while_parsing")]
    )
    r = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
    return len(r.failures) + len(r.errors)


print("unpatched:", run())
orig_add, orig_check = M._ScriptSize.add, M._ScriptSize.check
M._ScriptSize.add = lambda self, n: setattr(self, "size", self.size + n)
print("no running bound:", run())
M._ScriptSize.add = orig_add
M._ScriptSize.check = lambda self, size: None
print("no checks at all:", run())
M._ScriptSize.check = orig_check
M.AndB.OPS_SIZE = 2
print("and_b overcounts:", run())
M.AndB.OPS_SIZE = 1
M.Thresh.NEXT_OPS_SIZE = 0
print("thresh undercounts:", run())
