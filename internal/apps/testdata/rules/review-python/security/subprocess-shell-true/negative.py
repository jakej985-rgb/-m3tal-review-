import subprocess


def list_files():
    return subprocess.run(["ls"], shell=False)
