#!/usr/bin/env python3
# R-4 test data: how Class_Airspace_DFW.{shp,dbf} were cut from the full FAA shapefile.
# python3 -I extract_class_airspace.py <Class_Airspace> <out stem> -100.5 -94.5 30.5 35.0
"""Copy whole B/C/D records whose bounding box meets a lat/lon box into a new shp/shx/dbf.
Record contents (shape bytes and DBF row bytes) are copied byte for byte; only the file headers
and record numbers are rewritten."""
import struct,sys
src,dst=sys.argv[1],sys.argv[2]; lon0,lon1,lat0,lat1=map(float,sys.argv[3:7])
f=open(src+'.dbf','rb'); dh=f.read(32); n,hl,rl=struct.unpack('<IHH',dh[4:12]); f.seek(0); dhead=f.read(hl)
fields=[];o=32
while dhead[o]!=0x0D:
    d=dhead[o:o+32]; fields.append((d[:11].split(b'\0')[0].decode(),d[16])); o+=32
rows=[f.read(rl) for _ in range(n)]; tail=f.read()
ci=1
for name,L in fields:
    if name=='CLASS': break
    ci+=L
s=open(src+'.shp','rb'); sh=bytearray(s.read(100)); recs=[]
for i in range(n):
    num,cl=struct.unpack('>II',s.read(8)); body=s.read(cl*2)
    c=rows[i][ci:ci+1].decode()
    xmin,ymin,xmax,ymax=struct.unpack('<4d',body[4:36])
    if c in 'BCD' and xmax>=lon0 and xmin<=lon1 and ymax>=lat0 and ymin<=lat1:
        recs.append((i,body))
out=open(dst+'.shp','wb'); shx=open(dst+'.shx','wb'); off=50; idx=[]
bb=[min(struct.unpack('<d',b[4:12])[0] for _,b in recs),min(struct.unpack('<d',b[12:20])[0] for _,b in recs),
    max(struct.unpack('<d',b[20:28])[0] for _,b in recs),max(struct.unpack('<d',b[28:36])[0] for _,b in recs)]
body=b''.join(struct.pack('>II',k+1,len(b)//2)+b for k,(i,b) in enumerate(recs))
hdr=bytearray(sh); hdr[24:28]=struct.pack('>I',(100+len(body))//2); hdr[36:68]=struct.pack('<4d',*bb)
out.write(hdr+body)
xh=bytearray(sh); xh[24:28]=struct.pack('>I',(100+8*len(recs))//2); xh[36:68]=struct.pack('<4d',*bb); shx.write(xh)
for k,(i,b) in enumerate(recs): shx.write(struct.pack('>II',off,len(b)//2)); off+=4+len(b)//2
d=bytearray(dhead); d[4:8]=struct.pack('<I',len(recs)); 
open(dst+'.dbf','wb').write(bytes(d)+b''.join(rows[i] for i,_ in recs)+tail)
print(len(recs),'records', sum(struct.unpack('<I',b[40:44])[0] for _,b in recs),'points','originals',[i+1 for i,_ in recs][:5],'...')
open(dst+'.records.txt','w').write('\n'.join(str(i+1) for i,_ in recs)+'\n')
