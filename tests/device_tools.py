"""Use pinned device credentials in an existing two-relay integration lab."""

from device_sessions import active, device, snapshot
from integration import Lab, check


class DeviceLab(Lab):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pins = {"entry": device(self, "exit"), "exit": device(self, "entry")}

    def child(self, name, config):
        if name in self.pins:
            # Keep Lab.start's application, relay and quota settings identical.
            check(
                config.count("key-file test.key\n") == 1, "unexpected Lab credentials"
            )
            config = config.replace(
                "key-file test.key\n",
                f"device-key {name}.key\npeer-key {self.pins[name]}\nrekey-seconds 5\n",
            )
        return super().child(name, config)

    def checkpoint(self):
        self.before = {node: snapshot(node) for node in (self.entry, self.exit)}

    def wait_rotation(self):
        active(self, [state.generation + 1 for state in self.before.values()])
        for node, old in self.before.items():
            new = snapshot(node)
            check(new.rotations > old.rotations, f"{node.name} did not rotate")
            check(new.generation == new.rotations + 1, "device session restarted")
