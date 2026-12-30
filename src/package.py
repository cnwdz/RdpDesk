from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parent.parent
guide = (root/'使用说明.txt').read_text(encoding='utf-8').replace('\n','\r\n').encode('utf-8-sig')
(root/'V4131'/'使用说明.txt').write_bytes(guide)
path = root/'RdpDesk-V4.13.1.zip'
with ZipFile(path,'w',compression=ZIP_DEFLATED) as z:
    for name in ['RdpControl.exe','RdpRelay.exe']:
        z.write(root/'V4131'/name,name)
    z.writestr('使用说明.txt',guide)
with ZipFile(path) as z:
    assert z.testzip() is None
    for name in ['RdpControl.exe','RdpRelay.exe']:
        assert z.read(name)==(root/'V4131'/name).read_bytes()
    assert z.read('使用说明.txt')==guide
    print('Verified both executables and UTF-8 guide, archive size:',path.stat().st_size)
