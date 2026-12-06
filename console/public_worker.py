"""Resource-limited offline worker for the Linux public edition; not an OS sandbox."""
import resource
import sys
from pathlib import Path
import os

def main():
    root=Path(sys.argv[1]).resolve()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU,(90,95))
    resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.chdir(root)
    from console.worker import main as run
    return run()

if __name__=='__main__':
    raise SystemExit(main())
