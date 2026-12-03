#!/usr/bin/env python3
"""Acquire and inspect official English x64 Server evaluation installation media.

No VM is created and no global Proxmox configuration is modified. Conversion
snippets require explicit license-terms acceptance and use supported DISM.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from build import ROOT, STATE, private_json

SOURCES = {
    'server2012r2': {'page':'https://www.microsoft.com/en-us/evalcenter/download-windows-server-2012-r2','link_id':2195443,'build':'9600'},
    'server2016': {'page':'https://www.microsoft.com/en-us/evalcenter/download-windows-server-2016','link_id':2195174,'build':'14393'},
    'server2019': {'page':'https://www.microsoft.com/en-us/evalcenter/download-windows-server-2019','link_id':2195167,'build':'17763'},
}


def microsoft_url(url):
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or '').lower()
    if parsed.scheme != 'https' or parsed.username or parsed.password or parsed.port not in (None,443) or not (host == 'microsoft.com' or host.endswith('.microsoft.com')):
        raise ValueError('Evaluation media URL must remain on Microsoft HTTPS hosts')
    return url


class MicrosoftRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, request, response, code, message, headers, url):
        microsoft_url(url)
        self.chain.append({'status':code,'url':url})
        return super().redirect_request(request,response,code,message,headers,url)


def resolve_source(profile, output):
    source = SOURCES[profile]
    redirect = MicrosoftRedirects()
    opener = urllib.request.build_opener(redirect)
    with opener.open(source['page'],timeout=90) as response:
        page = response.read()
    if str(source['link_id']).encode() not in page:
        raise ValueError('Expected English ISO link is no longer on the official Evaluation Center page')
    (output/(profile+'.evalcenter.html')).write_bytes(page)
    link = 'https://go.microsoft.com/fwlink/p/?'+urllib.parse.urlencode({'LinkID':source['link_id'],'clcid':'0x409','country':'US','culture':'en-us'})
    redirect.chain = []
    with opener.open(urllib.request.Request(link,method='HEAD'),timeout=90) as response:
        final = microsoft_url(response.url)
        headers = dict(response.headers)
        size = int(response.headers['Content-Length'])
        etag = response.headers.get('ETag','')
    # ETag is an opaque version identifier, even when it resembles a digest.
    # These pages do not publish an independently verifiable SHA256 checksum.
    if not etag or size < 1024*1024*1024:
        raise ValueError('Official endpoint lacks expected length/version metadata; source needs review')
    result = {'profile_id':profile,'evaluation_center':source['page'],'download_link':link,'redirects':redirect.chain,'source_url':final,'expected_bytes':size,'etag':etag,'published_sha256':None,'sha256_source':'Computed from the complete Microsoft HTTPS download; not an independently published Microsoft checksum','http_headers':headers,'resolved_at':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    private_json(output/(profile+'.source.json'),result)
    return result


def file_hashes(path):
    sha256,sha1 = hashlib.sha256(),hashlib.sha1()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(8*1024*1024),b''):
            sha256.update(block)
            sha1.update(block)
    return {'sha256':sha256.hexdigest(),'sha1':sha1.hexdigest(),'bytes':path.stat().st_size}


def stable_file_hashes(path):
    first = file_hashes(path)
    if first != file_hashes(path):
        raise ValueError('File contents changed across complete hash reads; investigate host/storage before using media')
    return first


def download(source, destination):
    expected = source.get('expected_sha256')
    size = source['expected_bytes']
    fingerprint = {'url':source['source_url'],'sha256':expected,'bytes':size}
    if source.get('etag'):
        fingerprint['etag'] = source['etag']
    receipt_path = destination.with_suffix('.iso.hashes.json')
    if receipt_path.exists():
        receipt = json.loads(receipt_path.read_text())
        if receipt['source'] != fingerprint:
            raise ValueError('Saved ISO receipt belongs to different source metadata')
        if expected and expected != receipt['sha256']:
            raise ValueError('Saved receipt differs from the expected checksum')
        expected = receipt['sha256']
    if destination.exists():
        if not expected:
            raise ValueError('Existing ISO lacks a trusted checksum or acquisition receipt')
        hashes = stable_file_hashes(destination)
        if hashes['sha256'] != expected or hashes['bytes'] != size:
            raise ValueError('Existing ISO does not match the official source: '+str(destination))
        return hashes
    partial = destination.with_suffix('.iso.partial')
    fingerprint_path = destination.with_suffix('.iso.partial.json')
    if partial.exists() and (not fingerprint_path.is_file() or json.loads(fingerprint_path.read_text()) != fingerprint):
        raise ValueError('Unrecognized partial download; refusing to append bytes from a different source')
    private_json(fingerprint_path,fingerprint)
    for attempt in range(1,4):
        # A previous process may have finished writing before it was interrupted
        # during hashing. A range request from EOF would fail with HTTP 416.
        if partial.exists() and partial.stat().st_size >= size:
            hashes = stable_file_hashes(partial)
            if hashes['bytes'] == size and (not expected or hashes['sha256'] == expected):
                private_json(receipt_path,dict(hashes,source=fingerprint))
                partial.replace(destination)
                fingerprint_path.unlink()
                destination.chmod(0o600)
                return hashes
            partial.unlink()
        print(json.dumps({'profile':source['profile_id'],'download_attempt':attempt,'resume_bytes':partial.stat().st_size if partial.exists() else 0,'expected_bytes':size}),flush=True)
        # The redirect chain was validated above. Do not follow a new unexpected
        # redirect while transferring the ISO; verify both length and full hash.
        version_header = ['--header','If-Match: '+source['etag']] if source.get('etag') else []
        result = subprocess.run(['curl','--fail','--silent','--show-error','--proto','=https','--connect-timeout','30','--max-time','3600','--continue-at','-','--output',str(partial)]+version_header+[source['source_url']],check=False)
        if result.returncode == 0 and partial.stat().st_size == size:
            hashes = stable_file_hashes(partial)
            if not expected or hashes['sha256'] == expected:
                private_json(receipt_path,dict(hashes,source=fingerprint))
                partial.replace(destination)
                fingerprint_path.unlink()
                destination.chmod(0o600)
                return hashes
            # A complete but corrupt file cannot be fixed by appending bytes.
            partial.unlink()
            print('Complete transfer failed SHA256; retrying from byte 0.',flush=True)
        elif partial.exists() and partial.stat().st_size > size:
            partial.unlink()
        if attempt < 3:
            time.sleep(attempt*2)
    raise ValueError('Official ISO transfer failed length/checksum verification after 3 attempts: '+source['profile_id'])


def select_image(xml, profile):
    images = []
    for item in ET.fromstring(xml).findall('IMAGE'):
        windows = item.find('WINDOWS')
        if windows is None:
            continue
        version = windows.find('VERSION')
        if version is None:
            continue
        images.append({'index':int(item.attrib['INDEX']),'name':item.findtext('NAME'),'edition':windows.findtext('EDITIONID'),'installation_type':windows.findtext('INSTALLATIONTYPE'),'architecture':windows.findtext('ARCH'),'build':version.findtext('BUILD'),'revision':version.findtext('SPBUILD'),'language':windows.findtext('LANGUAGES/DEFAULT','')})
    selected = [image for image in images if image['edition']=='ServerStandardEval' and image['installation_type']=='Server' and image['architecture']=='9' and image['build']==SOURCES[profile]['build'] and image['language'].lower()=='en-us']
    if len(selected) != 1:
        raise ValueError('Expected exactly one x64 en-US Standard Evaluation Desktop image for '+profile)
    return images,selected[0]


def inspect_iso(iso, profile, output):
    listing = subprocess.run(['7z','l','-slt',str(iso)],check=True,stdout=subprocess.PIPE).stdout.decode('utf-8',errors='replace')
    matches = []
    for block in listing.split('\n\n'):
        fields = dict(line.split(' = ',1) for line in block.splitlines() if ' = ' in line)
        name = fields.get('Path','')
        if name.replace('\\','/').lower() == 'sources/install.wim':
            matches.append((name,int(fields['Size'])))
    if len(matches) != 1:
        raise ValueError('ISO does not contain exactly one sources/install.wim')
    scratch = output/'tmp'
    scratch.mkdir(mode=0o700,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=profile+'-',dir=str(scratch)) as temporary:
        wim = Path(temporary)/'install.wim'
        with wim.open('wb') as stream:
            subprocess.run(['7z','e','-so',str(iso),matches[0][0]],stdout=stream,check=True)
        if wim.stat().st_size != matches[0][1]:
            raise ValueError('Extracted WIM has the wrong length')
        verification = subprocess.run(['wimlib-imagex','verify',str(wim)],check=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout
        (output/(profile+'.wim-verify.log')).write_bytes(verification)
        xml = subprocess.run(['wimlib-imagex','info',str(wim),'--xml'],check=True,stdout=subprocess.PIPE).stdout
        (output/(profile+'.wim.xml')).write_bytes(xml)
        images,selected = select_image(xml,profile)
        prerequisites = []
        if profile == 'server2012r2':
            packages = subprocess.run(['wimlib-imagex','dir',str(wim),str(selected['index']),'--path=/Windows/servicing/Packages'],check=True,stdout=subprocess.PIPE).stdout.decode('utf-8',errors='replace')
            prerequisites = [line for line in packages.splitlines() if re.search(r'KB2919355.*\.mum$',line,re.I)]
            if not prerequisites:
                raise ValueError('Server2012R2 media lacks the required KB2919355 servicing-package manifests')
            (output/(profile+'.KB2919355.txt')).write_text('\n'.join(prerequisites)+'\n')
        return {'images':images,'selected_image':selected,'wim_verified':True,'kb2919355_package_manifests':prerequisites}


def conversion_snippet(profile, iso, evidence, output, iso_storage='local'):
    configured = json.loads((ROOT/'profiles'/(profile+'.json')).read_text())
    key = configured['product_key']
    if not re.fullmatch(r'[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}',key):
        raise ValueError('Profile lacks a valid matching GVLK')
    key_path = output/(profile+'.conversion-key.txt')
    descriptor = os.open(str(key_path),os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    os.fchmod(descriptor,0o600)
    with os.fdopen(descriptor,'w') as stream:
        stream.write(key+'\n')
    entry = {'iso_file':iso_storage+':iso/'+iso.name,'sha256':evidence['sha256'],'image_name':evidence['selected_image']['name'],'evaluation':True,'conversion':{'target_edition':'ServerStandard','accept_eula':True,'product_key_file':str(key_path.resolve())}}
    private_json(output/(profile+'.media-config.json'),{'media':{profile:entry}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profiles',nargs='*',metavar='PROFILE',help='server2012r2, server2016, server2019; defaults to all three')
    parser.add_argument('--output',type=Path,default=STATE/'media')
    parser.add_argument('--accept-eula',action='store_true',help='Also prepare explicit supported-conversion snippets with license-terms acceptance')
    parser.add_argument('--iso-storage',default='local',help='Intended ISO storage in snippets; does not upload media')
    parser.add_argument('--jobs',type=int,default=3,help='Concurrent ISO downloads, 1-3; WIM inspection remains serial')
    args = parser.parse_args()
    args.profiles = args.profiles or sorted(SOURCES)
    if set(args.profiles) - set(SOURCES):
        parser.error('Unknown profile; choose server2012r2, server2016 or server2019')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+',args.iso_storage):
        parser.error('Invalid ISO storage identifier')
    if not 1 <= args.jobs <= 3 or len(set(args.profiles)) != len(args.profiles):
        parser.error('Use 1-3 download jobs and do not repeat a profile')
    output = args.output.expanduser().resolve()
    output.mkdir(parents=True,exist_ok=True,mode=0o700)
    for tool in ('curl','7z','wimlib-imagex'):
        if not shutil.which(tool):
            parser.error('Required media-inspection tool is missing: '+tool)
    def acquire(profile):
        source = resolve_source(profile,output)
        iso = output/(profile+'-eval-en-us-x64.iso')
        hashes = download(source,iso)
        return profile,source,iso,hashes
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for profile,source,iso,hashes in pool.map(acquire,args.profiles):
            inspected = inspect_iso(iso,profile,output)
            if hashes != file_hashes(iso):
                raise ValueError('ISO bytes changed during WIM inspection; refusing to publish ready evidence')
            evidence = dict(source,**hashes,**inspected,iso=str(iso),verified_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
            private_json(output/(profile+'.evidence.json'),evidence)
            if args.accept_eula:
                conversion_snippet(profile,iso,evidence,output,args.iso_storage)
            print(json.dumps({'profile':profile,'iso':str(iso),'sha256':hashes['sha256'],'bytes':hashes['bytes'],'selected_image':inspected['selected_image'],'conversion_prepared':args.accept_eula}),flush=True)


if __name__ == '__main__':
    main()
