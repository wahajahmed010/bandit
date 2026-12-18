# Regression for issue #1493.
#
# Each line that combines a blacklisted module with another module on one
# ``import`` statement used to drop every finding after the first one that
# matched the inner loop in ``bandit.core.blacklisting.blacklist``. After
# the fix every matching ``(check, imported_name)`` pair is reported.
#
#   Line 1: ``import subprocess, pickle``           -> B404 + B403
#   Line 2: ``import pickle, subprocess``           -> B403 + B404 (reverse order)
#   Line 3: ``import subprocess, pickle, telnetlib`` -> B404 + B403 + B401
#   Line 4: ``from subprocess import Popen, call``  -> B404 once (one node, two
#                                                     imported names that both
#                                                     live under ``subprocess``,
#                                                     so only one B404 finding)
#   Line 5: ``from subprocess import Popen``        -> B404 (sanity check)
#   Line 6: ``import pickle``                       -> B403 (sanity check)
import subprocess, pickle
import pickle, subprocess
import subprocess, pickle, telnetlib
from subprocess import Popen, call
from subprocess import Popen
import pickle
