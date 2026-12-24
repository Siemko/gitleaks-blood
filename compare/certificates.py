"""Keys and certificates for the comparison: made with OpenSSL, then damaged at any level of their structure."""
import base64, os, re, subprocess, tempfile
from datetime import datetime

CONF="""[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
string_mask=%s
[dn]
C=PL
O=Some Org
CN=zażółć
emailAddress=a@b.c
[ext]
basicConstraints=critical,CA:TRUE,pathlen:3
keyUsage=critical,keyCertSign,cRLSign,digitalSignature
extendedKeyUsage=serverAuth,clientAuth,1.2.3.4
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always,issuer:always
subjectAltName=DNS:a.b,DNS:*.c.d,email:x@y.z,URI:https://u:p@h.i:80/x?y,IP:1.2.3.4,IP:::1,RID:1.2.3,otherName:1.2.3;UTF8:zz,dirName:dn
nameConstraints=critical,permitted;DNS:.example.com,permitted;email:u.v@w.com,permitted;email:.com,excluded;IP:10.0.0.0/255.255.0.0,excluded;URI:.uri.com,permitted;IP:1::/ffff::
crlDistributionPoints=URI:http://crl.x/y,crldp1
certificatePolicies=1.2.3.4,2.5.29.32.0,@pol
policyConstraints=requireExplicitPolicy:3,inhibitPolicyMapping:0
policyMappings=1.2.3:1.2.4,1.3.5:1.3.6
inhibitAnyPolicy=2
authorityInfoAccess=OCSP;URI:http://o.x/,caIssuers;URI:http://i.x/
noCheck=ignored
1.2.3.4.5=critical,ASN1:UTF8String:hi
[pol]
policyIdentifier=1.3.5.8
CPS.1=http://cps/
[crldp1]
fullname=URI:http://crl.z/,DNS:q
reasons=keyCompromise
"""

def parse(b,deep=0):
    """DER to [tag, bytes or list]; None when it isn't."""
    out=[];i=0
    while i<len(b):
        if i+2>len(b): return None
        t,l=b[i],b[i+1]; i+=2
        if t&31==31: return None
        if l>=128:
            n=l&127
            if n==0 or n>3 or i+n>len(b): return None
            l=int.from_bytes(b[i:i+n],'big'); i+=n
        if i+l>len(b): return None
        body=b[i:i+l]; i+=l; inner=None; wrap=0
        if deep<12:
            if t&32: inner=parse(body,deep+1)
            elif t==4 and l>1: inner=parse(body,deep+1)
            elif t==3 and l>2 and body[0]==0: inner=parse(body[1:],deep+1); wrap=1
        out.append([t,inner if inner else body,wrap if inner else 0])
    return out

def enc(nodes):
    out=b''
    for n in nodes:
        t,c,w=n[:3]; b=(b'\0' if w else b'')+(enc(c) if isinstance(c,list) else c); l=len(b)
        h=bytes([l]) if l<128 else (lambda x:bytes([128|len(x)])+x)(l.to_bytes((l.bit_length()+7)//8,'big'))
        if len(n)>3: h=n[3](h,l)
        out+=bytes([t])+h+b
    return out

def walk(nodes,out):
    for i,n in enumerate(nodes):
        out.append((nodes,i))
        if isinstance(n[1],list): walk(n[1],out)
    return out

TAGS=[1,2,3,4,5,6,10,12,18,19,20,22,23,24,30,48,49,128,129,130,134,135,160,161,162,163,31,0]

def mutate(rng,b):
    if rng.random()<0.12:
        b=bytearray(b)
        for _ in range(rng.choice((1,1,2,4))):
            k=rng.randrange(4); i=rng.randrange(len(b)) if b else 0
            if not b: break
            if rng.random()<.6: i=min(i,rng.randrange(60)%len(b))
            if k==0: b[i]=rng.randrange(256)
            elif k==1: del b[i:i+rng.choice((1,1,3,20))]
            elif k==2: b[i:i]=bytes(rng.randrange(256) for _ in range(rng.choice((1,2))))
            else: b[i]^=1<<rng.randrange(8)
        return bytes(b[:rng.randrange(len(b)+1)] if rng.random()<.1 else b)
    tree=parse(b)
    if not tree: return b
    for _ in range(rng.choice((1,1,1,2,3))):
        all=walk(tree,[]); 
        if not all: break
        nodes,i=rng.choice(all); n=nodes[i]; k=rng.randrange(13)
        if k==0: n[0]=rng.choice(TAGS)
        elif k==1: del nodes[i]
        elif k==2: nodes.insert(i,list(nodes[i]))
        elif k==3: nodes.insert(rng.randrange(len(nodes)+1),[rng.choice(TAGS[:26]),rng.choice((b'',b'\0',b'\xff',b'\1\2\3')),0])
        elif k==4: j=rng.randrange(len(nodes)); nodes[i],nodes[j]=nodes[j],nodes[i]
        elif k==5: o,j=rng.choice(all); n[:]=[o[j][0],o[j][1],o[j][2]] if n is not o[j] and not isinstance(o[j][1],list) else n
        elif k==6: n[3:]=[rng.choice((lambda h,l:bytes([l&127]),lambda h,l:b'\x80',lambda h,l:b'\x81'+bytes([l&255]),lambda h,l:b'\x82\0'+bytes([l&255]),lambda h,l:b'\x84'+l.to_bytes(4,'big'),lambda h,l:b'\x83'+(l+1).to_bytes(3,'big'),lambda h,l:bytes([l+1&127]),lambda h,l:b'\x84\xff\xff\xff\xff',lambda h,l:b'\x85\0\0\0\0\1'))]
        elif not isinstance(n[1],list):
            c=bytearray(n[1])
            if n[0]==2 and rng.random()<.6: v=int.from_bytes(c,'big',signed=True); v=rng.choice((0,1,2,3,-1,-v,v+1,v-1,v*2,v//2,65537,65536,1<<31,(1<<31)-1,1<<63,v+(1<<64),1<<200)); c=bytearray(v.to_bytes(v.bit_length()//8+1,'big',signed=True))
            elif n[0]==6 and rng.random()<.5: c=bytearray(rng.choice([a[j][1] for a,j in all if a[j][0]==6]+[b'\x80\1',b'\x2a\x80\1',b'\x8f\xff\xff\xff\x7f',b'\x2a\x87\xff\xff\xff\x7f',b'\x2a\x88\x80\x80\x80\0',b'\x55\x1d\x24',b'\x55',b'\x2a\x86',b'\x88\x80\x80\x80\x80\0']+[bytes([0x55,0x1d,x]) for x in (14,15,17,19,30,31,32,33,35,36,37,54)]))
            elif n[0] in (23,24) and rng.random()<.8: n[0]=rng.choice((23,24)); c=bytearray(rng.choice((b'230229120000Z',b'240229120000Z',b'2402291200Z',b'20240229120000Z',b'19000229120000Z',b'240229120000+0100',b'240229120000+0000',b'240229120000-2459',b'240229120000+2500',b'240229120060Z',b'240229120000.5Z',b'20240229120000.5Z',b'240229120000',b'500101000000Z',b'20240229120000-0060',b'00000101000000Z',b'2402291200+0130',b'241301120000Z',b'240431120000Z',b'240430240000Z',b'2404302359Z ',b'+50430235959Z')))
            elif n[0]&192==128 and rng.random()<.7: c=bytearray(rng.choice((b'',b'.',b'a..b',b'a.',b'.a',b'a b',b'\x80',b'a@b',b'"q q"@x',b'"q\\"@"@x',b'"\t"@x',b'a..b@c',b'.a@b',b'a@.b',b'a\\ b@c',b'a@b@c',b'@',b'1.2.3.4',b'::1',b'1234',b'12345678',b'\1\2\3\4\xff\xff\xf0\0',b'\1\2\3\4\xff\xf0\xf0\0',b'\1\2\3\4\xff\xf1\0\0',b'\0'*16,b'\0'*32,b'\0'*31+b'\1',b'http://a.b/',b'http://a..b/',b'http://[::1]/',b'http://a.b:x/',b'%zz',b':',b'http://a.b./x',b'mailto:x',b'http://\x7f/',b'\xc5\xbc')))
            elif n[0]==3 and c and rng.random()<.5: c[0]=rng.randrange(10)
            else:
                m=rng.randrange(5)
                if m==0 and c: c[rng.randrange(len(c))]=rng.randrange(256)
                elif m==1 and c: del c[rng.randrange(len(c)):]
                elif m==2: c+=bytes([rng.randrange(256)])
                elif m==3: c=c*2
                elif c: c[0]^=1<<rng.randrange(8)
            n[1]=bytes(c)
    return enc(tree)

def pem(rng,kind,b):
    t=base64.b64encode(b).decode(); nl='\n'; body=nl.join(t[i:i+64] for i in range(0,len(t),64))+nl if t else ''
    if rng.random()<.08:
        k=rng.randrange(14)
        if k==0: return f'junk\n-----BEGIN {kind}-----\n{body}-----END {kind}-----'
        if k==1: return f'-----BEGIN {kind}-----\r\nA: b\r\nC: d\r\n\r\n{body}-----END {kind}-----  \r\nx'
        if k==2: return f'-----BEGIN {kind}-----\n-----BEGIN {kind}-----\n{body}-----END {kind}-----\n'
        if k==3: return f'-----BEGIN {kind}-----\n{body}-----END X-----\n-----BEGIN {kind}-----\n{body}-----END {kind}-----\n'
        if k==4: return f'-----BEGIN {kind}-----\n{body}-----END {kind}-----x\n'
        if k==5: return f'-----BEGIN {kind}-----\n-----END {kind}-----\n'
        if k==6: return f'-----BEGIN {kind}----- \t\n {body} -----END {kind}-----\n'
        if k==7: return f'-----BEGIN {kind}-----\nA: b\n-----END {kind}-----\n'+f'-----BEGIN {kind}-----\n{body}-----END {kind}-----'
        if k==8: return f'-----BEGIN {kind}----\n{body}-----END {kind}----\n'
        if k==9: return f' -----BEGIN {kind}-----\n{body}-----END {kind}-----\n'
        if k==10: return f'-----BEGIN {kind}-----\n{body[:-3]}\n-----END {kind}-----\n'
        if k==11: return f'-----BEGIN {kind}-----\n{body}-----END {kind}-----'
        if k==12: s=f'-----BEGIN {kind}-----\n{body}-----END {kind}-----\n'; i=rng.randrange(len(s)); return s[:i]+rng.choice(('','-','\n',':',' ','x'))+s[i+1:]
        return f'-----BEGIN {kind}-----\n: \n{body}-----END {kind}-----\n'
    return f'-----BEGIN {kind}-----\n{body}-----END {kind}-----\n'

def der(text): return base64.b64decode("".join(text.split("-----")[2].split()))

def b64(text): return base64.b64encode(text.encode()).decode()

def openssl(*argv, stdin=None):
    r = subprocess.run(["openssl", *argv], input=stdin, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return r.stdout if r.returncode == 0 else ""

def seeds(ref):
    """Keys of every kind as (name of the block, DER, certificates for it)."""
    keys = [openssl("ecparam", "-genkey", "-noout", "-name", c) for c in ("secp224r1", "prime256v1", "secp384r1", "secp521r1", "secp256k1")]
    keys += [openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + c) for c in ("P-224", "P-256", "P-384", "P-521", "secp256k1")]
    for n in ("512", "1024", "1025", "2048"):
        keys += [openssl("genrsa", "-traditional", n), openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:" + n)]
    three = openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-pkeyopt", "rsa_keygen_primes:3")
    keys += [three, openssl("rsa", "-traditional", stdin=three)]
    keys += [openssl("genpkey", "-algorithm", a) for a in ("ed25519", "x25519", "ed448")]
    out = []
    with tempfile.TemporaryDirectory() as d:
        def write(name, text):
            with open(f"{d}/{name}", "w") as f: f.write(text)
            return f"{d}/{name}"
        write("a.txt", "AKIAIMNOJVGFDXXXE4OA")
        dsa = [ref, "dir", d + "/a.txt", "-f", "template", "-r", "-", "--report-template", write("t", '{{genPrivateKey "dsa"}}')]
        keys.append(subprocess.run(dsa, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout)
        for key in filter(None, keys):
            certs = []
            for mask, days in (("utf8only", "30"), ("default", "20000"), ("nombstr", "9")):
                cert = openssl("req", "-x509", "-new", "-key", write("k", key), "-config", write("c", CONF % mask), "-days", days, "-utf8")
                if cert: certs.append(der(cert))
            out.append((re.search("BEGIN (.*?)-----", key).group(1), der(key), certs))
    return out

TIME = {23: "%y%m%d%H%M%SZ", 24: "%Y%m%d%H%M%SZ"}

def blank(match):
    """A certificate without what is new on every run: serial number, clock and signature, and new keys."""
    try: tree = parse(der(match.group().decode()))
    except ValueError: return match.group()
    if not tree: return match.group()
    body = tree[0][1][0][1]
    start, end = (datetime.strptime(t[1].decode(), TIME[t[0]]) for t in body[4][1])
    body[1], body[4], tree[0][1][2] = "serial", [t[0] for t in body[4][1]] + [round((end - start).total_seconds() / 60)], "signature"
    return repr(tree).encode()

CERT = rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----"
KEY = rb"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"

def tidy(text):
    if b"BEGIN " not in text: return text
    if b"new keys" in text: return re.sub(CERT + b"|" + KEY, b"<pem>", text, flags=re.S)
    # In messages line breaks are escaped, and the text is only as long as Go shows it.
    text = re.sub(rb"(-----BEGIN CERTIFICATE-----)\\n.*?(-----END CERTIFICATE-----)", rb"\1\2", text)
    return re.sub(CERT, blank, text, flags=re.S)

NAMES = ['"a"', '""', '"root*"', '"a&b"', '"za\u017c\u00f3\u0142\u0107"', '"a\\xff"', '"a b, c=d"', '"a@b"', '"\u65e5\u672c"', "1", "nil", '(repeat 70 "x")']
LISTS = ["nil", "(list)", '(list "1.2.3.4")', '(list "::1" "::ffff:9.8.7.6" "fe80::1:2")', '(list "1::%a")', '(list "a.b" "*.c")', '(list "x" 1)', "(list nil)", '(list "\u017c")', '(list "")', "1", '(splitList "," "a,b")', '(list "01.2.3.4")', '(list "1.2.3")', "(list (list 1))"]
DAYS = ["1", "0", "-5", "365", "20000", "100000", "106751", "106752", "5000000", "-800000", '"1"', "1.5", "nil"]
USES = ["{{$c.Cert}}{{$c.Key}}", "{{$c.Cert}}{{$c.Key}}", "{{$c.Cert}}{{$c.Key}}", "{{toJson $c}}", '{{printf "%T" $c}}', "{{typeOf $c}} {{kindOf $c}}", "{{len $c}}", "{{$c.Nope}}", "{{range $c}}x{{end}}",
        "{{eq $c $c}}{{deepEqual $c $c}}", "{{empty $c}}{{if $c}}y{{end}}", "{{index $c 0}}", "{{$c.Cert 1}}"]

def template(rng, seeds):
    usual = lambda values: rng.choice(values) if rng.random() < 0.3 else values[0]
    kind, key, certs = rng.choice(seeds)
    if rng.random() < 0.35:
        given = lambda: "(b64dec \"" + b64(pem(rng, *rng.choice(seeds)[:2])) + "\")"
        wish = lambda: f"{rng.choice(NAMES)} {rng.choice(LISTS)} {rng.choice(LISTS)} {usual(DAYS)}"
        call = rng.choice(["self", "signed", "ca", "new"] if rng.random() < 0.3 else ["self", "signed", "ca"])
        issuer = usual(["$a", "nil", "1", ".", "$x"])
        if call == "new": return "new keys {{$c := " + rng.choice([f"genCA {usual(NAMES)} {usual(DAYS)}", "genSelfSignedCert " + wish()]) + "}}" + rng.choice(USES[:5])
        if call == "ca": text = f"genCAWithKey {rng.choice(NAMES)} {rng.choice(DAYS)} {given()}"
        elif call == "self": text = f"genSelfSignedCertWithKey {wish()} {given()}"
        else: text = f"genSignedCertWithKey {wish()} {issuer} {given()}"
        return '{{$x := "x"}}{{$a := genCAWithKey ' + f"{rng.choice(NAMES[:9])} 5 {given()}" + "}}{{$c := " + text + "}}" + rng.choice(USES)
    if certs and rng.random() < 0.6:
        cert = rng.choice(certs)
        if rng.random() < 0.95: cert = mutate(rng, cert)
        if rng.random() < 0.05: key = mutate(rng, key)
        return '{{$k := b64dec "%s"}}{{$c := genSignedCertWithKey "a" nil nil 1 (buildCustomCert "%s" "%s") $k}}{{$c.Cert}}{{$c.Key}}' % ((k := b64(pem(rng, kind, key))), b64(pem(rng, "CERTIFICATE", cert)), k)
    if rng.random() < 0.07: kind = rng.choice(["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "X PRIVATE KEY", " PRIVATE KEY", "CERTIFICATE"])
    return '{{$c := genCAWithKey "a" 1 (b64dec "%s")}}{{$c.Cert}}{{$c.Key}}' % b64(pem(rng, kind, mutate(rng, key)))
