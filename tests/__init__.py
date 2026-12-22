"""Keep the suite away from the developer's own Legion data.

Tests point HOME at a temporary directory and expect the data directory to follow it. With LEGION_HOME exported they
would read and migrate the real legion.conf instead, so it is dropped here, and HOME starts out temporary for the
tests that do not set one. The same goes for the temporary folder, which another user may own, and for API keys.
"""
import atexit
import os
import shutil
import tempfile

os.environ.pop("LEGION_HOME", None)
for _key in ("SHODAN_API_KEY", "CHAOS_API_KEY", "GRAYHATWARFARE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
             "LM_STUDIO_API_KEY"):
    os.environ.pop(_key, None)
_home = tempfile.mkdtemp(prefix="legion-tests-home-")
os.environ["HOME"] = _home
os.environ["LEGION_TMPDIR"] = os.path.join(_home, "tmp")
tempfile.tempdir = _home  # so that files a test forgets go with it
atexit.register(shutil.rmtree, _home, ignore_errors=True)
