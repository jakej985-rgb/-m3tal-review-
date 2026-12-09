import subprocess


def list_files(pattern):
    return subprocess.run("ls " + pattern, shell=True)
