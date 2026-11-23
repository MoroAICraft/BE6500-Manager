"""9AE: OFFLINE ONLY. Rebase vetted RU/EN v7 screen edits on private 9AD bytes.

No router I/O, no auto-install, no execution of code inside payload ZIP.
A strict fail-closed preview of three live screen templates and five earlier targets.
"""
from __future__ import annotations
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import zipfile

from .core import SafetyError
from .ruen_live_rebase import load_9aa, _verified_zip_bytes
from .ruen_trial_9ac import load_private_pair, RECEIPT_REBASE_SHA256
from .ruen_screen_backup_9ad import PROTOCOL as P9AD, TARGETS as SCREEN_TARGETS

PROTOCOL='BE6500_RUEN_SCREEN_REBASE_9AE'
EXPECTED_9AD_SHA='4874dae36ce579aa7055dc2188a35e23bfb22ff14f49826274f3aabbb92cca85'
EXPECTED_V7_SHA='9661494040ade93be937e1abdeb6fe108e442e60d66a9c516ad81523cb9c5e5c'
V7_NAME='RU_EN_v7_OFFLINE_SCREEN_FIXES.zip'
V7_PREFIX='BE6500_RU_EN_V7/'
SHA=re.compile(r'[0-9a-f]{64}\Z')
SCREENS=('index','apindex','wifi')
SOURCE_NAMES={
 'index':'index.htm','apindex':'apindex.htm','wifi':'setting/wifi.htm'
}


def sha(data):return hashlib.sha256(data).hexdigest()


def bundled_v7():
    folder=(Path(sys.executable).resolve().parent if getattr(sys,'frozen',False)
            else Path(__file__).resolve().parent.parent)
    return folder/'localization_payload'/V7_NAME


def load_9ad(path):
    p=Path(path)
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size>900_000:raise ValueError('size')
        raw=p.read_bytes()
        if sha(raw)!=EXPECTED_9AD_SHA:raise ValueError('receipt hash')
        z=_verified_zip_bytes(raw,4,750_000)
        try:
            if set(z.namelist())!={'manifest.json'}|{'files/'+k+'.bin' for k in SCREENS}:raise ValueError('members')
            m=json.loads(z.read('manifest.json'))
            if (m.get('protocol')!=P9AD or m.get('device')!='Xiaomi BE6500 RN02' or
                m.get('firmware')!='MiWiFi 1.0.64' or m.get('router_write')!='NONE' or
                m.get('install_authorized') is not False or
                m.get('baseline_9aa_sha256')!='43b01095537323472c1e76115b90989d1c00f316149d8f4d111ce5817d33f3c9' or
                set(m.get('files',{}))!=set(SCREENS)):
                raise ValueError('manifest')
            out={}
            for key,path,limit in SCREEN_TARGETS:
                item=m['files'][key]
                buf=z.read('files/'+key+'.bin')
                if (item.get('path')!=path or item.get('size')!=len(buf) or len(buf)>limit or
                    sha(buf)!=item.get('sha256') or not re.fullmatch(r'[0-7]{3,4}',item.get('mode','')) or
                    type(item.get('uid')) is not int or type(item.get('gid')) is not int or
                    item.get('nlink')!=1):raise ValueError('metadata')
                out[key]=buf
            return m,out
        finally:z.close()
    except (OSError,ValueError,TypeError,KeyError,zipfile.BadZipFile,UnicodeError,RuntimeError):
        raise SafetyError('9AE: приватная копия 9AD или её метаданные не соответствуют квитанции.') from None


def load_v7(path=None):
    p=Path(path) if path is not None else bundled_v7()
    try:
        if not p.is_file() or p.is_symlink() or p.stat().st_size>500_000:raise ValueError('file')
        raw=p.read_bytes()
        if sha(raw)!=EXPECTED_V7_SHA:raise ValueError('v7 hash')
        z=_verified_zip_bytes(raw,20,800_000)
        try:
            dev=json.loads(z.read(V7_PREFIX+'development_manifest.json'))
            if (dev.get('protocol')!='BE6500_RUEN_V7_OFFLINE_SCREEN_FIXES' or
                dev.get('install_authorized') is not False or
                dev.get('approved_master_pairs_preserved')!=261 or
                dev.get('legacy_catalog_fallback_still_present') is not True):raise ValueError('dev')
            outputs={}
            for key,name in [('ru','base.ru.lmo'),('en','base.en.lmo')]:
                buf=z.read(V7_PREFIX+'candidate/languages/'+name)
                expected=dev['files'][name]
                if len(buf)!=expected['size'] or sha(buf)!=expected['sha256']:
                    raise ValueError('catalog integrity')
                outputs[key]=buf
            for key,name in [('index','index.htm'),('apindex','apindex.htm')]:
                original=z.read(V7_PREFIX+'reference_source/'+name)
                if sha(original)!=dev['source_stage8_sha256'][name]:raise ValueError('reference')
                result,_=patch_screen(name,original)
                expected=z.read(V7_PREFIX+'candidate/templates/'+name)
                if result!=expected or sha(result)!=dev['files']['templates/'+name]['sha256']:
                    raise ValueError('patch verified')
            return outputs
        finally:z.close()
    except (OSError,ValueError,TypeError,KeyError,zipfile.BadZipFile,UnicodeError,RuntimeError):
        raise SafetyError('9AE: RU/EN v7 не соответствует проверенной офлайн-сборке.') from None


def _rules(name):
    steps=[]
    for freq in ('2.4GHz','5GHz','5GHz-Game'):
        steps.append((f'<b>{freq}</b><span>频段</span>',f'<b><%:{freq}频段%></b><span></span>',1,'band_'+freq))
    for band in ('2g','5g','5g2'):
        steps.extend([
            (f'class="wifi_{band}_name">Wi-Fi名称', f'class="wifi_{band}_name"><%:Wi-Fi名称%>',1,'ssid_'+band),
            (f'class="passwd_{band}">Wi-Fi密码：',f'class="passwd_{band}"><%:Wi-Fi密码：%>',1,'password_'+band),
            (f'class="wifi_{band}_online">连接设备数量 --',f'class="wifi_{band}_online"><%:连接设备数量（无线）%> --',1,'count_'+band)])
    steps.extend([
        (' >设置</a>',' ><%:配置无线网络%></a>',3,'wifi_buttons'),
        (".html('Wi-Fi名称：'+",".html('<%:Wi-Fi名称：%>'+",1 if name=='index.htm' else 3,'js_ssid'),
        (".html('Wi-Fi密码: 未设置');",".html('<%:Wi-Fi密码: 未设置%>');",1 if name=='index.htm' else 3,'js_password'),
        (".html('连接设备数量：'+",".html('<%:连接设备数量（无线）%>'+",1 if name=='index.htm' else 3,'js_count')])
    return [(a.encode('utf-8'),b.encode('utf-8'),n,label) for a,b,n,label in steps]


def patch_screen(name, data):
    if name not in ('index.htm','apindex.htm') or not isinstance(data,bytes):
        raise SafetyError('9AE: неподтверждённый тип шаблона.')
    original=data
    rules=_rules(name)
    for a,b,n,label in rules:
        if a==b or data.count(a)!=n or data.count(b)!=0:
            raise SafetyError('9AE: строка '+name+'/'+label+' отличается или неоднозначна. Без изменений.')
        data=data.replace(a,b)
    undo=data
    for a,b,n,label in reversed(rules):
        if undo.count(b)!=n:
            raise SafetyError('9AE: обратная проверка '+name+'/'+label+' не пройдена.')
        undo=undo.replace(b,a)
    if undo!=original:
        raise SafetyError('9AE: шаблон не восстановился побайтно.')
    return data,len(rules)


class Receipt:
    def __init__(self,sha9ae,checks):self.sha9ae=sha9ae;self.checks=checks
    def text(self,lang='ru'):
        return '\n'.join(('BE6500 RN02 / 1.0.64 — RU/EN screen rebase 9AE (offline)',
          'protocol='+PROTOCOL,'state=OFFLINE_V7_REBASED_NOT_INSTALLED',
          'private_snapshot_9ad=VERIFIED','private_snapshot_9aa=VERIFIED',
          'private_candidate_9ab=VERIFIED',
          'reversible_screen_changes='+str(self.checks),
          'private_package_9ae_sha256='+self.sha9ae,
          'router_write=NONE','trial_started=NO','permanent_install=NO',
          'ssh_root_modified=NO','firewall_modified=NO','xmir_modified=NO',
          'private_contents_exported=NO',''))


def rebase_9ad(b9aa,b9ab,b9ad,destination,*,v7=None):
    """Produce private, noninstaller ZIP only, never SSH and never overwrite."""
    dst=Path(destination)
    if dst.exists() or dst.is_symlink():raise SafetyError('9AE: файл назначения уже существует.')
    m9aa,prior=load_9aa(Path(b9aa))
    _,old_five=load_private_pair(b9aa,b9ab)
    m9ad,live=load_9ad(b9ad)
    if (m9ad['luci_sha256']!=m9aa['baseline_luci_sha256'] or
        m9ad['firewall_sha256']!=m9aa['baseline_firewall_sha256']):
        raise SafetyError('9AE: 9AA и 9AD относятся к различным состояниям настроек.')
    langs=load_v7(v7)
    patched={};checks=0
    for key in ('index','apindex'):
        patched[key],n=patch_screen(SOURCE_NAMES[key].split('/')[-1],live[key]);checks+=n
    # 9AD Wi-Fi screen is deliberately NOT patched: it uses language keys in v7 catalogs.
    files=dict(old_five)
    files['ru']=langs['ru'];files['en']=langs['en']
    files.update(patched)
    files['wifi']=live['wifi']
    meta={'protocol':PROTOCOL,'device':'Xiaomi BE6500 RN02','firmware':'MiWiFi 1.0.64',
          'private_baseline_9aa_sha256':sha(Path(b9aa).read_bytes()),
          'private_rebase_9ab_sha256':sha(Path(b9ab).read_bytes()),
          'private_screen_9ad_sha256':sha(Path(b9ad).read_bytes()),
          'approved_pairs_preserved':261,'sources':{},'targets':{},
          'kind':'PRIVATE_OFFLINE_V7_CANDIDATE_NOT_INSTALLER',
          'router_write':'NONE','install_authorized':False,
          'factory_origin_asserted':False,'reversible_screen_changes':checks}
    for key,path,limit in SCREEN_TARGETS:
        meta['sources'][key]=m9ad['files'][key]
    for key,content in files.items():
        meta['targets'][key]={'sha256':sha(content),'size':len(content),'name':'payload/'+key+'.bin'}
    blob=io.BytesIO()
    with zipfile.ZipFile(blob,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for key in sorted(files):z.writestr('payload/'+key+'.bin',files[key])
        z.writestr('recipe.json',json.dumps(meta,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    out=blob.getvalue()
    z=_verified_zip_bytes(out,9,1_400_000)
    try:
        if set(z.namelist())!={'recipe.json'}|{'payload/'+k+'.bin' for k in files}:
            raise SafetyError('9AE: неверные компоненты архива.')
        for key,data in files.items():
            if z.read('payload/'+key+'.bin')!=data:raise SafetyError('9AE: ошибка упаковки.')
    finally:z.close()
    try:
        fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as f:f.write(out);f.flush();os.fsync(f.fileno())
    except Exception:
        dst.unlink(missing_ok=True)
        raise SafetyError('9AE: не удалось записать архив на ПК.') from None
    return Receipt(sha(out),checks)
