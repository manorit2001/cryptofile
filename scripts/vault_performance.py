"""Run the prebuilt synthetic test, excluding compilation from wall time/RSS."""
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time


def benchmark_binary(lines):
    binaries = [item["executable"] for item in map(json.loads, lines)
                if item.get("reason") == "compiler-artifact"
                and item.get("target", {}).get("name") == "performance"
                and item.get("profile", {}).get("test") and item.get("executable")]
    if len(binaries) != 1:
        raise ValueError("expected exactly one performance test executable")
    return binaries[0]


def main():
    binary = benchmark_binary(Path(sys.argv[1]).read_text().splitlines())
    output = Path("performance.json").resolve()
    output.unlink(missing_ok=True)
    start = time.monotonic()
    subprocess.run([binary, "--ignored", "--exact", "synthetic_vault_operations", "--nocapture"],
                   env={**os.environ, "VAULT_PERFORMANCE_JSON": str(output)}, check=True)
    metrics = json.loads(output.read_text())
    metrics.update(wall_seconds=time.monotonic() - start,
                   peak_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                   commit=os.environ.get("GITHUB_SHA", "local"))
    output.write_text(json.dumps(metrics, indent=2) + "\n")
    summary = ("## Synthetic vault performance (Linux)\n\n"
               "Informational single sample; no timing thresholds. Build time excluded. "
               "RSS covers the test process; sizes are logical file bytes.\n\n"
               "| Metric | Value |\n| --- | ---: |\n" +
               "".join(f"| {key} | {value} |\n" for key, value in metrics.items()) +
               "\nCompare archived performance.json files across weekly runs; runner noise applies.\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            stream.write(summary)
    print(summary)


if __name__ == "__main__":
    main()
