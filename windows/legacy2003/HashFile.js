// SHA-256 for Windows Script Host 5.x; no PowerShell or external runtime.
// Node exports exist only for deterministic host-side algorithm tests.
function Sha256() {
    this.h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    this.buffer = []; this.bytes = 0; this.finished = false;
}
Sha256.prototype.block = function (b) {
    var k = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    function r(x,n) { return (x >>> n) | (x << (32-n)); }
    var w=[],i,s0,s1,a=this.h[0],c=this.h[2],d=this.h[3],e=this.h[4],f=this.h[5],g=this.h[6],h=this.h[7],bb=this.h[1],t1,t2;
    for(i=0;i<16;i++) w[i]=(b[i*4]<<24)|(b[i*4+1]<<16)|(b[i*4+2]<<8)|b[i*4+3];
    for(i=16;i<64;i++) {
        s0=r(w[i-15],7)^r(w[i-15],18)^(w[i-15]>>>3);
        s1=r(w[i-2],17)^r(w[i-2],19)^(w[i-2]>>>10);
        w[i]=(w[i-16]+s0+w[i-7]+s1)|0;
    }
    for(i=0;i<64;i++) {
        t1=(h+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+k[i]+w[i])|0;
        t2=((r(a,2)^r(a,13)^r(a,22))+((a&bb)^(a&c)^(bb&c)))|0;
        h=g;g=f;f=e;e=(d+t1)|0;d=c;c=bb;bb=a;a=(t1+t2)|0;
    }
    var values=[a,bb,c,d,e,f,g,h];
    for(i=0;i<8;i++) this.h[i]=(this.h[i]+values[i])|0;
};
Sha256.prototype.update = function (data) {
    if(this.finished) throw new Error('Hash already finished');
    this.bytes+=data.length;
    for(var i=0;i<data.length;i++) {
        this.buffer.push(data[i]);
        if(this.buffer.length===64) { this.block(this.buffer);this.buffer=[]; }
    }
};
Sha256.prototype.digest = function () {
    if(this.finished) throw new Error('Hash already finished');
    var high=Math.floor(this.bytes/536870912),low=(this.bytes*8)>>>0,i,out='',hex;
    this.buffer.push(128);
    while(this.buffer.length!==56) {
        if(this.buffer.length===64) { this.block(this.buffer);this.buffer=[]; }
        if(this.buffer.length!==56) this.buffer.push(0);
    }
    for(i=3;i>=0;i--) this.buffer.push((high>>>(i*8))&255);
    for(i=3;i>=0;i--) this.buffer.push((low>>>(i*8))&255);
    this.block(this.buffer);this.finished=true;
    for(i=0;i<8;i++) { hex=(this.h[i]>>>0).toString(16);out+=('00000000'+hex).slice(-8); }
    return out;
};
function bytesFromHex(text, count) {
    if(typeof text !== 'string' || typeof count !== 'number' || count < 0 ||
       count !== Math.floor(count) || count > 1048576) throw new Error('Invalid binary chunk length');
    text = text.replace(/[ \t\r\n]/g, '');
    if(text.length !== count * 2 || /[^0-9a-f]/i.test(text)) throw new Error('Invalid binary chunk encoding');
    var bytes = [], i;
    for(i = 0; i < text.length; i += 2) bytes.push(parseInt(text.substr(i, 2), 16));
    return bytes;
}
if(typeof module!=='undefined' && module.exports) {
    module.exports=Sha256;
    module.exports.bytesFromHex=bytesFromHex;
}
if(typeof WScript!=='undefined') {
    try {
        if(WScript.Arguments.length!==1) throw new Error('Exactly one file path is required');
        var stream=new ActiveXObject('ADODB.Stream'),hash=new Sha256();
        var document=new ActiveXObject('Msxml2.DOMDocument.3.0');
        var chunk=document.createElement('bytes'),position,count,size;
        chunk.dataType='bin.hex';
        stream.Type=1;stream.Open();stream.LoadFromFile(WScript.Arguments(0));
        size=Number(stream.Size);
        while(!stream.EOS) {
            position=Number(stream.Position);
            // Classic NT5 JScript cannot wrap ADODB's SAFEARRAY(UI1) in
            // VBArray. MSXML 3 converts that COM value without interpreting
            // bytes as text; validate the exact resulting chunk length.
            chunk.nodeTypedValue=stream.Read(1048576);
            count=Number(stream.Position)-position;
            if(count <= 0) throw new Error('Binary stream made no progress');
            hash.update(bytesFromHex(String(chunk.text),count));
        }
        if(hash.bytes !== size) throw new Error('Binary stream length changed while hashing');
        stream.Close();WScript.StdOut.WriteLine(hash.digest());
    } catch(error) {
        var errorNumber = typeof error.number === 'number' ? error.number : 'unknown';
        var errorText = String(error.description || error.message || 'No error description');
        WScript.StdErr.WriteLine('SHA-256 failed (' + errorNumber + '): ' + errorText.substr(0, 1024));
        WScript.Quit(1);
    }
}
