from pathlib import Path
from PIL import Image, ImageDraw

p=Path(__file__).resolve().parent
im=Image.new('RGBA',(256,256))
d=ImageDraw.Draw(im)
d.rounded_rectangle((3,3,252,252),54,'#205AC7')
d.rounded_rectangle((34,48,222,175),17,'#FFFFFF')
d.rounded_rectangle((46,60,210,163),9,'#205AC7')
d.rounded_rectangle((119,166,137,204),5,'#FFFFFF')
d.rounded_rectangle((84,196,172,209),6,'#FFFFFF')
d.line([(82,94),(170,94),(150,74)],'#FFFFFF',11,joint='curve')
d.line([(170,130),(82,130),(102,150)],'#ACF6DB',11,joint='curve')
im.save(p/'Desk.ico',sizes=[(x,x) for x in (16,24,32,48,64,128,256)])
