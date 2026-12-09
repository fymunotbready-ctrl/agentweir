# The evidence pack you can sell

`deliver.sh` is the manual step that turns a verified log into the thing a buyer
receives. It runs only commands that already exist in the binary, and it refuses
to build a pack from a log that does not verify.

```
make
./examples/delivery/deliver.sh audit.jsonl pack/
```

The pack holds a readable report, a zip a third party can check with `python3`
only, a host table, a timeline, the supervisor scan, and a blank invoice
template. `README.txt` states the limits in the same words as the report, so the
buyer reads them before anyone signs.

What it does not do: it does not set a price, sign a contract, or prove that the
log is complete. A log with no checkpoint gives `verify.py` exit 3, which means
"unproven", and the pack says so on the first page.
