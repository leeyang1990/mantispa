"""Session-only LaunchAgent. No persistent login item is installed."""
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import time

from sources import STATE

os.umask(0o077)
label = 'local.vps-monitor-demo'
domain = f'gui/{os.getuid()}'
plist = STATE/(label+'.plist')
cmd = sys.argv[1] if len(sys.argv)==2 else ''
if cmd == 'start':
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    log = STATE/'service.log'
    log.touch(mode=0o600, exist_ok=True)
    config = dict(Label=label,
                  ProgramArguments=[sys.executable, '-B', str(Path(__file__).resolve().with_name('server.py'))],
                  RunAtLoad=True, KeepAlive=True, ThrottleInterval=30,
                  StandardErrorPath=str(log), ExitTimeOut=25)
    plist.write_bytes(plistlib.dumps(config))
    subprocess.run(['launchctl','bootstrap',domain,str(plist)],check=True)
    print('http://127.0.0.1:8080/')
elif cmd == 'stop':
    subprocess.run(['launchctl','bootout',domain+'/'+label],check=True)
    for _ in range(120):
        if subprocess.run(['launchctl','print',domain+'/'+label], capture_output=True).returncode:
            break
        time.sleep(0.25)
    else:
        sys.exit('进程仍在退出，请稍后检查状态')
elif cmd == 'status':
    result = subprocess.run(['launchctl','print',domain+'/'+label], capture_output=True)
    print('运行中' if b'state = running' in result.stdout else '未运行')
else:
    sys.exit('python3 mac.py start | status | stop')
