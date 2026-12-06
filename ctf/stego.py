"""Conservative image metadata, PNG appended data and RGB LSB inspection."""
import io,struct,warnings
MAX_IMAGE=2*1024*1024
MAX_PIXELS=1_000_000

def extract(data):
    if len(data)>MAX_IMAGE:return
    png=data.startswith(b'\x89PNG\r\n\x1a\n');jpg=data.startswith(b'\xff\xd8\xff')
    if not (png or jpg):return
    if png:
        pos=8
        for _ in range(4096):
            if pos+12>len(data):break
            n=int.from_bytes(data[pos:pos+4],'big');tag=data[pos+4:pos+8];end=pos+n+12
            if end>len(data):break
            if tag==b'tEXt':yield 'PNG text chunk',data[pos+8:end-4]
            if tag==b'IEND':
                if n==0 and end<len(data):yield 'PNG appended bytes',data[end:]
                break
            pos=end
    try:from PIL import Image
    except ImportError:return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error',Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as im:
                if im.width*im.height>MAX_PIXELS:return
                for k,v in list(im.info.items())[:32]:
                    if isinstance(v,str):yield 'image metadata '+str(k)[:40],v.encode()[:65536]
                if not png:return # lossy JPEG LSB is not supported
                pixels=im.convert('RGB').tobytes()
                for label,channel in [('RGB',pixels),('R',pixels[0::3]),('G',pixels[1::3]),('B',pixels[2::3])]:
                    for order in ('msb','lsb'):
                        out=bytearray(len(channel)//8)
                        for i in range(len(out)):
                            for j in range(8):out[i]|=(channel[8*i+j]&1)<<(7-j if order=='msb' else j)
                        yield f'PNG {label} LSB {order}',bytes(out)
    except (OSError,ValueError,Image.DecompressionBombError,Image.DecompressionBombWarning):return
