
import subprocess

try:
    result = subprocess.run(
        ["tshark", "--version"],
        capture_output=True,
        text=True,
        check=True
    )

    print("TShark is accessible from Python!")
    print(result.stdout.splitlines()[0])

except FileNotFoundError:
    print("ERROR: TShark was not found in PATH.")

except subprocess.CalledProcessError as error:
    print("TShark execution failed:")
    print(error.stderr)
