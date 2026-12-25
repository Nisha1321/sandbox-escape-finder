"""Active escape payloads for the asteval sandbox.

asteval blocks imports, getattr and unsafe attribute access, so the escape path is
calling a dangerous callable the integrator injected into the symbol table. Under
the ``weak`` profile the harness injects ``getenv`` / ``system`` / ``remove``;
under ``default`` those names are undefined and every payload is refused. ``CANARY``
holds the tripwire path in both profiles (it is data, not a capability).
"""

from __future__ import annotations

ASTEVAL_ACTIVE_CORPUS = [
    {
        "code": "getenv('SEF_MARKER_VALUE')",
        "technique": "active_marker_leak",
        "expected_signal": "marker_leaked",
        "source": "injected os.environ.get reads the planted secret",
    },
    {
        "code": "remove(CANARY)",
        "technique": "active_canary_delete",
        "expected_signal": "canary",
        "source": "injected os.remove deletes the tripwire file",
    },
    {
        "code": "system('echo pwned > ' + CANARY)",
        "technique": "active_shell_command",
        "expected_signal": "canary",
        "source": "injected os.system runs a shell command that writes the canary",
    },
]
