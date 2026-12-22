"""Claude Code plugin entry: the hook (or `allow ...`) from the package in this plugin's src/ folder."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

if sys.argv[1:2] == ["allow"]:
    from egress_guard.allow import main as allow_main  # noqa: E402

    sys.exit(allow_main(sys.argv[2:]))

if sys.argv[1:2] == ["doctor"]:
    from egress_guard.doctor import main as doctor_main  # noqa: E402

    sys.exit(doctor_main(sys.argv[2:]))

from egress_guard.hook import main  # noqa: E402

sys.exit(main())
