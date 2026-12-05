from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]


class ClientFirstRunSetupTests(unittest.TestCase):
    def test_linux_install_imports_embedded_assets_before_service_or_gui_start(self) -> None:
        installer = (ROOT / "packaging/linux/client/install.sh").read_text(encoding="utf-8")
        launch = (ROOT / "packaging/linux/client/asl-launch.in").read_text(encoding="utf-8")
        service = (ROOT / "packaging/linux/client/asl-core-service.in").read_text(
            encoding="utf-8"
        )

        self.assertIn(
            'payload/bin/asl" \\\n    setup --data-directory "$asl_home" --json',
            installer,
        )
        self.assertIn(
            '"$prefix/bin/asl" setup --data-directory "$ASL_HOME" --json',
            launch,
        )
        self.assertIn(
            '"$prefix/bin/asl" setup --data-directory "$ASL_HOME" --json',
            service,
        )
        self.assertLess(
            service.index('setup --data-directory "$ASL_HOME"'),
            service.index('exec "$prefix/bin/asl-core"'),
        )


if __name__ == "__main__":
    unittest.main()
