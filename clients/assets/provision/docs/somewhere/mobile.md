# Mobile devices and forwarding

Read `~/stack/AGENTS.md` for shared rules. Use your project's setup instructions for its application server, device tests, and service ports.

## Check device access

Run Android emulators on a host that supports them. Provisioned guests set `ANDROID_ADB_SERVER_ADDRESS` from the configured host alias. Run `adb devices` from the guest to confirm that the selected host exposes the intended device before running a test such as `maestro test flow.yaml`. If there is no device, ask the host operator to confirm the intended emulator or physical device and the ADB listener. Keep the listener limited to the intended network.

## Connect to a guest service

Select the exact machine and service port before setting up a forward. From the host, use `sw machine forward --help` for the supported forwarding options. Check who owns the local port before using it. Stop your forward before switching machines, then reload the application so it connects to the selected guest. Forward Metro only if the workflow needs it.

For an Android app that uses device-local service URLs, use `adb -s <serial> reverse` on the host for the required ports. Recheck the device serial and port mapping after switching machines.
