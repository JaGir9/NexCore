"""Bounded, local, read-only format inspection for explicitly chosen data.
No bulk string extraction, credential recovery, executable loading or crypto guessing.
Existing reversible workspace codec logic is not changed.
"""
from __future__ import annotations
import base64
import bz2
import csv
import gzip
import html
import io
import json
import lzma
from pathlib import Path
import quopri
import re
import tomllib
import urllib.parse
import xml.etree.ElementTree as ET
import zlib
import NexCore as core

ROOT = Path(__file__).resolve().parent
MAX_INPUT = 2 * 1024 * 1024
MAX_OUTPUT = 8 * 1024 * 1024
MAX_FIELDS = 10000
FORMATS = ("auto","base16","base32","base32hex","base64","base64url","base58","base85","ascii85",
           "url","html","unicode","quoted-printable","utf8","utf16","utf32","gzip","bzip2",
           "xz","lzma","zlib","zstd","brotli","lz4","json","xml","toml","csv","yaml","msgpack","protobuf","cbor","sqlite")
HEADER_TYPES = {"1":"Class","2":"FileFacade","3":"SyntheticClass","4":"MultiFileClassFacade","5":"MultiFileClassPart"}

def limit_read(reader, maximum=MAX_OUTPUT):
    data=reader.read(maximum+1)
    if len(data)>maximum:
        raise ValueError("Decoder output limit exceeded")
    return data

def read_input(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_size > MAX_INPUT:
        raise ValueError("Select a regular file of at most 2 MiB")
    with path.open("rb") as f:
        return limit_read(f,MAX_INPUT)

def text_unescape(text):
    """Decode literal Unicode and Java-style escapes without evaluating code."""
    def replacement(m):
        token=m.group(0)
        short={"n":"\n","r":"\r","t":"\t","b":"\b","f":"\f","\\":"\\",'"':'"',"'":"'"}
        if token[1]=="u" or token[1]=="U":
            return chr(int(token[2:],16))
        return short[token[1]]
    result=re.sub(r'\\(?:u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[nrtbf\\"\'])',replacement,text)
    return result.encode("utf-16","surrogatepass").decode("utf-16")

def base58(data):
    alphabet=b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    # Big integer conversion is deliberately limited to small standalone values.
    if len(data)>4096:
        raise ValueError("Base58 input limit is 4096 bytes")
    n=0
    for c in data:
        n=n*58+alphabet.index(c)
    zero=len(data)-len(data.lstrip(b"1"))
    return b"\0"*zero+n.to_bytes((n.bit_length()+7)//8,"big")

def identify(raw):
    signatures=((b"\x1f\x8b","gzip"),(b"BZh","bzip2"),(b"\xfd7zXZ\x00","xz"),
                (b"\x28\xb5\x2f\xfd","zstd"),(b"\x04\x22\x4d\x18","lz4"),(b"\xd9\xd9\xf7","cbor"),(b"SQLite format 3\x00","sqlite"),(b"\xff\xfe\x00\x00","utf32"),(b"\x00\x00\xfe\xff","utf32"),
                (b"\xff\xfe","utf16"),(b"\xfe\xff","utf16"),(b"\xef\xbb\xbf","utf8"))
    for prefix,mode in signatures:
        if raw.startswith(prefix): return mode
    if raw.startswith((b"PK\x03\x04",b"PK\x05\x06",b"7z\xbc\xaf\x27\x1c",b"Rar!")):
        return "archive"
    if raw.startswith((b"Salted__",b"NEXCORE",b"age-encryption.org/v1",b"-----BEGIN PGP")):
        return "protected"
    if raw.startswith((b"dex\n",b"\xca\xfe\xba\xbe",b"\x7fELF",b"MZ",b"\x00asm")):
        return "compiled"
    t=raw.lstrip()
    if t.startswith((b"{",b"[")):
        try:
            json.loads(raw)
            return "json"
        except (ValueError,UnicodeError,RecursionError):
            pass
    if t.startswith(b"<") and b"<!DOCTYPE" not in raw.upper() and b"<!ENTITY" not in raw.upper():
        return "xml"
    return "unknown"

def decompress(raw,mode):
    if mode=="gzip":
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f: return limit_read(f)
    if mode=="bzip2":
        with bz2.BZ2File(io.BytesIO(raw)) as f: return limit_read(f)
    if mode in ("xz","lzma"):
        d=lzma.LZMADecompressor(format=lzma.FORMAT_AUTO,memlimit=64*1024*1024)
        out=d.decompress(raw,max_length=MAX_OUTPUT+1)
        if not d.eof or d.unused_data: raise ValueError("Invalid or oversized LZMA stream")
        return out
    if mode=="zlib":
        d=zlib.decompressobj()
        out=d.decompress(raw,MAX_OUTPUT+1)
        if not d.eof or d.unused_data or d.unconsumed_tail: raise ValueError("Invalid or oversized zlib stream")
        return out
    if mode=="zstd":
        import zstandard
        with zstandard.ZstdDecompressor(max_window_size=65536).stream_reader(io.BytesIO(raw),read_across_frames=True) as f:
            return limit_read(f)
    if mode=="lz4":
        import lz4.frame
        with lz4.frame.open(io.BytesIO(raw),mode="rb") as f: return limit_read(f)
    if mode=="brotli":
        import brotli
        d=brotli.Decompressor()
        out=bytearray()
        for offset in range(0,len(raw),256):
            out.extend(d.process(raw[offset:offset+256]))
            if len(out)>MAX_OUTPUT: raise ValueError("Brotli output limit exceeded")
        if not d.is_finished(): raise ValueError("Incomplete Brotli stream")
        return bytes(out)
    raise ValueError("Unknown compression")

def decode_bytes(raw,mode):
    if mode in ("gzip","bzip2","xz","lzma","zlib","zstd","brotli","lz4"):
        out=decompress(raw,mode)
    elif mode=="base16": out=base64.b16decode(raw.strip(),casefold=True)
    elif mode=="base32": out=base64.b32decode(raw.strip(),casefold=True)
    elif mode=="base32hex": out=base64.b32hexdecode(raw.strip(),casefold=True)
    elif mode=="base64": out=base64.b64decode(raw.strip(),validate=True)
    elif mode=="base64url":
        text=raw.strip()
        if not re.fullmatch(rb"[A-Za-z0-9_-]*={0,2}",text): raise ValueError("Invalid base64url")
        out=base64.b64decode(text,altchars=b"-_",validate=True)
    elif mode=="base58": out=base58(raw.strip())
    elif mode=="base85": out=base64.b85decode(raw.strip())
    elif mode=="ascii85": out=base64.a85decode(raw.strip(),adobe=raw.strip().startswith(b"<~"))
    elif mode=="url":
        text=raw.decode("ascii")
        if re.search(r"%(?![0-9A-Fa-f]{2})",text): raise ValueError("Invalid percent escape")
        out=urllib.parse.unquote_to_bytes(text)
    elif mode=="html": out=html.unescape(raw.decode("utf-8")).encode("utf-8")
    elif mode=="unicode": out=text_unescape(raw.decode("utf-8")).encode("utf-8")
    elif mode=="quoted-printable": out=quopri.decodestring(raw)
    elif mode in ("utf8","utf16","utf32"):
        codec={"utf8":"utf-8-sig","utf16":"utf-16","utf32":"utf-32"}[mode]
        out=raw.decode(codec).encode("utf-8")
    else: raise ValueError("Select an explicit supported codec")
    if len(out)>MAX_OUTPUT: raise ValueError("Output limit exceeded")
    return out

def read_varint(raw,pos):
    n=0
    for i in range(10):
        if pos>=len(raw): raise ValueError("Truncated protobuf varint")
        b=raw[pos]; pos+=1
        if i==9 and b>1: raise ValueError("Varint exceeds 64 bits")
        n|=(b&127)<<(i*7)
        if b<128: return n,pos
    raise ValueError("Malformed varint")

def protobuf_summary(raw):
    """Wire-format structure only; no field meanings or payload values."""
    pos=0; count=0; wires={}
    while pos<len(raw):
        tag,pos=read_varint(raw,pos)
        field=tag>>3; wire=tag&7
        if not 1<=field<=536870911 or wire not in (0,1,2,5):
            raise ValueError("Unsupported protobuf wire structure")
        if wire==0: _,pos=read_varint(raw,pos)
        elif wire==1: pos+=8
        elif wire==5: pos+=4
        else:
            n,pos=read_varint(raw,pos)
            pos+=n
        if pos>len(raw): raise ValueError("Truncated protobuf field")
        count+=1
        if count>MAX_FIELDS: raise ValueError("Field limit exceeded")
        wires[str(wire)]=wires.get(str(wire),0)+1
    return {"field_count":count,"wire_type_counts":wires,"schema":"required to interpret fields"}

def cbor_summary(raw):
    """Bounded definite-length CBOR structural reader, no object construction.
    Tags are counted, not executed; map keys and values are never returned.
    Indefinite-length and trailing data require manual review.
    """
    pos=0; items=0; types={}
    def take(n):
        nonlocal pos
        if n<0 or pos+n>len(raw): raise ValueError("Truncated CBOR")
        start=pos; pos+=n
        return raw[start:pos]
    def item(depth=0):
        nonlocal items
        if depth>48 or items>=MAX_FIELDS: raise ValueError("CBOR nesting/item limit")
        initial=take(1)[0]; major,ai=initial>>5,initial&31
        items+=1; types[str(major)]=types.get(str(major),0)+1
        if ai<24: n=ai
        elif ai in (24,25,26,27): n=int.from_bytes(take(1<<(ai-24)),"big")
        else: raise ValueError("Unsupported CBOR indefinite/reserved length")
        if major in (2,3):
            value=take(n)
            if major==3: value.decode("utf-8")
        elif major in (4,5):
            count=n*(2 if major==5 else 1)
            if count>MAX_FIELDS-items: raise ValueError("CBOR item limit")
            for _ in range(count): item(depth+1)
        elif major==6: item(depth+1)
        return major
    top=item()
    if pos!=len(raw): raise ValueError("Trailing CBOR data")
    return {"top_level_major_type":top,"item_count":items,"major_type_counts":types,
            "subset":"definite-length only; no semantic tag interpretation"}

def sqlite_summary(raw):
    if len(raw)<100 or not raw.startswith(b"SQLite format 3\0"):
        raise ValueError("Invalid SQLite header")
    page=int.from_bytes(raw[16:18],"big")
    if page==1: page=65536
    if page<512 or page>65536 or page&(page-1): raise ValueError("Invalid SQLite page size")
    return {"page_size":page,"declared_pages":int.from_bytes(raw[28:32],"big"),
            "header_only":True,"database_queries_executed":False}

def yaml_summary(raw):
    """Use parser events only, without resolving tags or constructing objects."""
    import yaml
    count=0; documents=0; aliases=0; depth=0
    for event in yaml.parse(raw,Loader=yaml.SafeLoader):
        count+=1
        if isinstance(event,yaml.events.DocumentStartEvent): documents+=1
        if isinstance(event,yaml.events.AliasEvent): aliases+=1
        if isinstance(event,(yaml.events.MappingStartEvent,yaml.events.SequenceStartEvent)): depth+=1
        if isinstance(event,(yaml.events.MappingEndEvent,yaml.events.SequenceEndEvent)): depth-=1
        if count>MAX_FIELDS or depth>48: raise ValueError("YAML event/depth limit")
    return {"event_count":count,"documents":documents,"alias_count":aliases,"objects_constructed":False}

def structure_summary(raw,mode):
    if mode=="cbor": return cbor_summary(raw)
    if mode=="sqlite": return sqlite_summary(raw)
    if mode=="yaml": return yaml_summary(raw)
    if mode=="protobuf": return protobuf_summary(raw)
    if mode=="json": obj=json.loads(raw)
    elif mode=="toml": obj=tomllib.loads(raw.decode("utf-8"))
    elif mode=="msgpack":
        import msgpack
        obj=msgpack.unpackb(raw,raw=False,strict_map_key=False,max_str_len=MAX_INPUT,max_bin_len=MAX_INPUT,
                           max_array_len=MAX_FIELDS,max_map_len=MAX_FIELDS,max_ext_len=MAX_INPUT)
    elif mode=="xml":
        if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper() or b"\0" in raw:
            raise ValueError("XML DTD/entity or non-UTF8 input refused")
        root=ET.fromstring(raw.decode("utf-8"))
        count=sum(1 for _ in root.iter())
        if count>MAX_FIELDS: raise ValueError("XML element limit exceeded")
        return {"element_count":count}
    elif mode=="csv":
        count=0; columns=0
        for row in csv.reader(io.StringIO(raw.decode("utf-8-sig")),strict=True):
            count+=1; columns=max(columns,len(row))
            if count>MAX_FIELDS or columns>MAX_FIELDS: raise ValueError("CSV limit exceeded")
        return {"row_count":count,"max_columns":columns}
    else: raise ValueError("Unsupported structure")
    return {"top_level_type":type(obj).__name__,"top_level_items":len(obj) if isinstance(obj,(dict,list,tuple)) else None}

STRUCTURES={"json","xml","toml","csv","msgpack","protobuf","cbor","sqlite","yaml"}
COMPRESSIONS={"gzip","bzip2","xz","lzma","zlib","zstd","brotli","lz4"}

def inspect(raw,mode="auto"):
    detected=identify(raw)
    chosen=detected if mode=="auto" else mode
    result={"requested":mode,"detected":detected,"selected":chosen,"input_bytes":len(raw),
            "status":"REVIEW_REQUIRED","payload_exported":False}
    if chosen in ("unknown","archive","compiled","protected"):
        result["note"]={"unknown":"Choose a known format explicitly; no guessed or recursive decode.",
                        "archive":"Use existing archive tooling with authorized input.",
                        "compiled":"Use existing analysis tools; not original source.",
                        "protected":"Requires original key/password and known algorithm."}[chosen]
        return result
    if chosen in STRUCTURES:
        result.update(status="STRUCTURE_READ",structure=structure_summary(raw,chosen))
    else:
        out=decode_bytes(raw,chosen)
        result.update(status="CODEC_READ",decoded_bytes=len(out),decoded_format=identify(out))
        try:
            result["valid_utf8"]=bool(out.decode("utf-8") is not None)
        except UnicodeError:
            result["valid_utf8"]=False
        # No decoded values exported by this automatic inspection path.
        # Strong-signature nested compression may be validated on one explicitly selected file.
        if chosen in COMPRESSIONS:
            chain=[chosen]
            budget=len(out)
            next_kind=identify(out)
            while next_kind in COMPRESSIONS and len(chain)<4 and budget<16*1024*1024:
                out=decode_bytes(out,next_kind)
                budget+=len(out)
                if budget>16*1024*1024: raise ValueError("Total compression inspection budget exceeded")
                chain.append(next_kind)
                next_kind=identify(out)
            result.update(compression_chain=chain,terminal_detected=next_kind,
                          terminal_bytes=len(out),layer_limit_reached=next_kind in COMPRESSIONS)
            if next_kind in STRUCTURES:
                result["terminal_structure"]=structure_summary(out,next_kind)
    return result

def annotation_body(source, start):
    """Find a literal annotation's closing paren, respecting quoted strings."""
    quote=False; escape=False; depth=1
    for i in range(start,len(source)):
        ch=source[i]
        if quote:
            if escape: escape=False
            elif ch=="\\": escape=True
            elif ch=='"': quote=False
        elif ch=='"': quote=True
        elif ch=="(": depth+=1
        elif ch==")":
            depth-=1
            if depth==0: return source[start:i]
    raise ValueError("Unterminated Kotlin annotation")

def java_metadata(source):
    """Read one literal Kotlin annotation, not arbitrary strings or application code."""
    if len(source)>MAX_INPUT: raise ValueError("Input exceeds limit")
    if not re.search(r"(?m)^\s*import\s+kotlin\.Metadata\s*;",source) and "@kotlin.Metadata" not in source:
        raise ValueError("Expected a Kotlin Metadata annotation")
    token=re.search(r"@(?:kotlin\.)?Metadata\s*\(",source)
    if not token: raise ValueError("No Kotlin metadata annotation")
    body=annotation_body(source,token.end())
    # Read only literal array members, never evaluate Java expressions.
    literal=re.compile(r'"(?:\\(?:u[0-9A-Fa-f]{4}|[nrtbf\\"\' ])|[^"\\\r\n])*"')
    def arr(name):
        m=re.search(r"\b"+name+r"\s*=\s*\{",body)
        if not m: return []
        i=m.end(); values=[]
        while True:
            ws=re.match(r"\s*",body[i:]); i+=ws.end()
            if i<len(body) and body[i]=="}": return values
            item=literal.match(body,i)
            if not item: raise ValueError("Metadata array must contain literal strings")
            values.append(text_unescape(item.group()[1:-1]))
            if len(values)>2048: raise ValueError("Too many metadata strings")
            i=item.end()
            ws=re.match(r"\s*",body[i:]); i+=ws.end()
            if i<len(body) and body[i]=="}": return values
            if i>=len(body) or body[i]!=",": raise ValueError("Invalid metadata array")
            i+=1
    mv=re.search(r"\bmv\s*=\s*\{\s*(\d+(?:\s*,\s*\d+)*)\s*\}",body)
    versions=[int(n) for n in mv.group(1).split(",")] if mv else []
    def scalar(name,default):
        m=re.search(r"\b"+name+r"\s*=\s*(\d+)\s*(?:,|$)",body)
        return int(m.group(1)) if m else default
    d1,d2=arr("d1"),arr("d2")
    if not versions or len(versions)>8 or not d1 or sum(len(x) for x in d1+d2)>MAX_INPUT:
        raise ValueError("Missing or oversized metadata arrays")
    return {"kind":scalar("k",1),"version":versions,"d1":d1,"d2":d2,"xi":scalar("xi",0),
            "xi_symbolic":bool(re.search(r"\bxi\s*=\s*[A-Za-z_]",body))}

def kotlin_bytes(strings):
    """Kotlin BitEncoding: direct byte marker or legacy modulo-128/7-bit envelope.
    Based on JetBrains Kotlin v2.2.21 BitEncoding/UtfEncoding format.
    No class loading or code execution.
    """
    value="".join(strings)
    if not value or len(value)>MAX_INPUT: raise ValueError("Invalid metadata data1")
    if value[0]=="\x00":
        return bytes(ord(c) for c in value[1:])
    if value[0]=="\uffff": value=value[1:]
    if any(ord(c)>127 for c in value): raise ValueError("Invalid legacy metadata encoding")
    out=bytearray(); acc=0; bits=0
    for c in value:
        acc|=((ord(c)-1)&127)<<bits
        bits+=7
        if bits>=8:
            out.append(acc&255)
            acc>>=8; bits-=8
    return bytes(out)

def declaration_fields(raw):
    """Return only field number, wire type and scalar for this bounded metadata parser."""
    fields=[]; pos=0
    while pos<len(raw):
        tag,pos=read_varint(raw,pos)
        num,wire=tag>>3,tag&7
        if not 1<=num<=536870911 or wire not in (0,1,2,5): raise ValueError("Invalid metadata field")
        value=None
        if wire==0: value,pos=read_varint(raw,pos)
        elif wire==1: pos+=8
        elif wire==5: pos+=4
        else:
            n,pos=read_varint(raw,pos)
            pos+=n
        if pos>len(raw) or len(fields)>=MAX_FIELDS: raise ValueError("Metadata field limit or truncated payload")
        fields.append((num,wire,value))
    return fields

def kotlin_summary(source):
    """Subset of Kotlin JVM metadata v1.4-2.2 schema, read-only declaration statistics.
    Decodes actual data1 bytes, validates delimited string table and class/package
    protobuf wire framing. Does not resolve the name table, types or extensions.
    Never exports data1/data2 strings, declaration names or executable code.
    """
    h=java_metadata(source)
    result={"status":"HEADER_ONLY","metadata_kind":HEADER_TYPES.get(str(h["kind"]),"Unknown"),
            "metadata_version":h["version"],"d1_strings":len(h["d1"]),"d2_strings":len(h["d2"]),
            "symbolic_xi_unresolved":h["xi_symbolic"],"payload_exported":False}
    version=(h["version"]+[0,0])[:2]
    if not ((version[0]==1 and 4<=version[1]<=9) or (version[0]==2 and version[1]<=2)):
        result["note"]="Metadata version outside supported structural subset."
        return result
    if h["kind"] not in (1,2,5):
        result["note"]="Metadata kind only supported at header level."
        return result
    try:
        data=kotlin_bytes(h["d1"])
        n,pos=read_varint(data,0)
        if pos+n>=len(data): raise ValueError("Missing class/package payload")
        declaration_fields(data[pos:pos+n]) # StringTableTypes framing.
        fields=declaration_fields(data[pos+n:])
        def count(number): return sum(1 for k,w,_ in fields if k==number and w==2)
        if h["kind"]==1:
            fq=[v for k,w,v in fields if k==3 and w==0]
            if len(fq)!=1: raise ValueError("Missing class name index")
            flags=[v for k,w,v in fields if k==1 and w==0]
            if len(flags)>1 or (flags and flags[0]>0xffffffff): raise ValueError("Invalid flags")
            class_kinds=("CLASS","INTERFACE","ENUM_CLASS","ENUM_ENTRY","ANNOTATION_CLASS","OBJECT","COMPANION_OBJECT","UNKNOWN")
            # Kotlin Flags: annotation bit, visibility (3 bits), modality (2 bits), class kind (3 bits).
            kind=class_kinds[((flags[0] if flags else 6)>>6)&7]
            result.update(declaration_kind=kind,constructor_count=count(8),
                          function_count=count(9),property_count=count(10),type_alias_count=count(11))
        else:
            result.update(function_count=count(3),property_count=count(4),type_alias_count=count(5))
        result.update(status="STRUCTURE_READ",reader="LOCAL_KOTLIN_SCHEMA_SUBSET",
                      note="Read-only top-level declaration structure; names/types/extensions not resolved. Not source code.")
    except (ValueError,UnicodeError):
        result["note"]="Metadata envelope or declaration structure unsupported; header retained."
    return result

def workspace_coverage(mapping,reports):
    """Aggregate existing recovery results without opening additional app payloads."""
    formats={}
    for row in mapping.get("project_inventory",{}).values():
        name=row.get("format","unknown")
        formats[name]=formats.get(name,0)+1
    codecs={}
    for row in mapping.get("files",[]):
        for name in row.get("layers",[]):
            codecs[name]=codecs.get(name,0)+1
    result={"status":"FORMAT_COVERAGE","file_format_counts":formats,
            "existing_reversible_codec_counts":codecs,
            "decoded_copy_count":len(mapping.get("files",[])),"payload_exported":False,
            "note":"Aggregate inventory only; format labels are not proof every file was decoded. Menu 12/13 for standalone authorized input."}
    (reports/"DECODER_COVERAGE.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    (reports/"DECODER_COVERAGE.txt").write_text("\n".join(f"{k}: {v}" for k,v in result.items())+"\n",encoding="utf-8")

def save_report(path,mode,metadata=False):
    data=read_input(path)
    try:
        result=kotlin_summary(data.decode("utf-8")) if metadata else inspect(data,mode)
    except Exception as e:
        # Decoder/library errors are reported without exposing data in exceptions.
        result={"status":"REVIEW_REQUIRED","requested":"kotlin-metadata" if metadata else mode,
                "error_type":type(e).__name__,"payload_exported":False,
                "note":"Invalid/unsupported data or missing decoder. No source modified."}
    # No input content, decoded payload or secrets are stored in these reports.
    out=core.new_output("metadata-review" if metadata else "format-review",path)
    (out/"DECODER_REPORT.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    (out/"DECODER_REPORT.txt").write_text("\n".join(f"{k}: {v}" for k,v in result.items())+"\n",encoding="utf-8")
    print("DECODER:",result["status"],"| OUTPUT:",out)
    return out
