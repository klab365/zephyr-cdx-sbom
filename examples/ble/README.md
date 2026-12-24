# BLE advertising example

A standalone Zephyr Bluetooth LE broadcaster. It uses the shared West workspace and pinned manifest from [`hello-world`](../hello-world/README.md); initialize that workspace first with `mise run setup` and `mise run west-update` from the repository root.

For an nRF52840 DK, from `examples/`:

```sh
../.venv/bin/python -m west build -b nrf52840dk_nrf52840 ble -d ble/build
../.venv/bin/python -m west sbom ble/build --verbose
```

The build requires the Zephyr SDK and the board's West modules (including `hal_nordic`), which are selected by the shared manifest. Running the firmware requires compatible hardware. The output is `ble/build/sbom.cdx.json`. Bluetooth subsystems may be grouped under the Zephyr component rather than listed separately.
