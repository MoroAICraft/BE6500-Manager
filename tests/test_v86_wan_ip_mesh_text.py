"""Regression for v86 display-only WAN/IP/Mesh translations; no network I/O."""
from __future__ import annotations
import hashlib
import subprocess
import shutil
import unittest
from pathlib import Path
from be6500 import embedded_ruen_v11 as embedded
from be6500 import ruen_v11_trial as trial

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'resources/dynamic_messages_v85.txt'
H=lambda b:hashlib.sha256(b).hexdigest()
PREVIOUS_GJS_SHA='4893940881d7817671c96798dcab6814b2befd9d339cbbe7818896021bd4ed7e'
# Expected values for previous v85 FIX1 (verified independently by original archive).
PREVIOUS_GJS_SIZE=74891
PREVIOUS_STARTUP_SHA='cdb91df054042be7ee32a2aaf65d9b6657e25088c13cc09ec9855d0ff893be75'
PREFIX_SHA='b92151dfd6c3a691402128995608f7cc94158f30f31cbcc5679112a70bc78dcc'
BASELINE={
    'ru':'96d55e4436bc045edbf0692837df9fb2ee539cd3e2cec24b05eb1bf010339b63',
    'en':'220afc99b1796530e5a6a9e8c5883069a534ca40f4b4b38af05ce836ec8da214',
    'sysinfo':'a9ca3972e022922fe8b5cd8e26b322e5467eb50390277d7facf2734f10f06b48',
    'sysinfo_ap':'c1cd02fcdea83e1c062e96c8222a64a3eb8565082dc9f29f81f9a7fe26f5c44d',
    'index':'2f7d002aaaebfaa8e6ebcd67f98890962c17294bbb9d6ef04c8bc1ae4094d67d',
    'apindex':'e8aa9dbfceeb367be997ef91f8a1f9d9bf2ed4b011ef21da98afe21074362f0c',
    'wifi':'ca154426e0cf7a994fcd8b87cb5ec7d0122715b4522a32bcbfbf4cc097b351a3',
    'dualwan':'148da2365475665a70a5ea73f6b64244a859813c6c4e624af2f007fd88412c2d',
}

class V86DisplayOnly(unittest.TestCase):
    def test_static_pinning_and_old_f19_startup_is_preserved(self):
        p=embedded.load_approved()
        self.assertEqual(set(p.files),set(trial.UPLOAD))
        self.assertEqual(p.digest,embedded.APPROVED_V87_TEXT_DIGEST)
        self.assertEqual(H(p.files['gjs'][:67083]),PREFIX_SHA)
        self.assertTrue(p.files['gjs'].endswith(SCRIPT.read_bytes()))
        for name,expected in BASELINE.items():
            with self.subTest(file=name):self.assertEqual(H(p.files[name]),expected)
        self.assertEqual(p.startup.count(b'mount -o bind'),5)
        self.assertIn(f'{len(p.files["gjs"])}:0:0:1',p.startup.decode('utf-8'))
        self.assertEqual(p.startup.decode('utf-8').count(H(p.files['gjs'])),4)
        self.assertLess(len(p.startup),70000)
        restored=(p.startup.decode('utf-8')
                  .replace(H(p.files['gjs']),PREVIOUS_GJS_SHA)
                  .replace(f'{len(p.files["gjs"])}:0:0:1',f'{PREVIOUS_GJS_SIZE}:0:0:1'))
        self.assertEqual(H(restored.encode('utf-8')),PREVIOUS_STARTUP_SHA)

    def test_only_display_text_and_chinese_bypass(self):
        source=SCRIPT.read_text(encoding='utf-8')
        self.assertIn('if be65_v85_lang == "ru" or be65_v85_lang == "en" then',source)
        for marker in ['ipConflictLeadCN','ipConflictLinkCN','wanSetupTitleCN',
                       'wanSetupBodyCN','wanSetupCheckCN','wanSetupButtonCN',
                       'noWanRulesCN','inWanSetupPrompt','var meshButton']:
            self.assertIn(marker,source)
        for prohibited in ['XMLHttpRequest','fetch(','$.ajax','localStorage',
                           'eval(','innerHTML =','window.location=',
                           'uci set','nvram set','document.write','addEventListener("click"']:
            self.assertNotIn(prohibited,source)
        self.assertEqual(source.count('<script type="text/javascript">'),1)
        self.assertEqual(source.count('</script>'),1)

    @unittest.skipUnless(shutil.which('node'),'Optional Node.js mock-browser tests')
    def test_runtime_both_languages_and_mutations_keep_links_and_buttons(self):
        harness=r'''
"use strict";
const assert=require('assert');
const src=require('fs').readFileSync(0,'utf8');
const lang=process.argv[1],tr=(ru,en)=>lang==='ru'?ru:en;
const txt=v=>({nodeType:3,nodeName:'#text',nodeValue:v,parentNode:null,get textContent(){return this.nodeValue;}});
function el(name,...children){const o={nodeType:1,nodeName:name,parentNode:null,children:[],href:null,
    get textContent(){return this.children.map(x=>x.textContent||'').join('');},
    appendChild(x){x.parentNode=this;this.children.push(x);return x;}};
    children.forEach(x=>o.appendChild(x));return o;}
const IP_PART='检测到与上级路由器存在IP冲突，请';
const IP_LINK='修改局域网IP地址网段';
const ipLead=txt(IP_PART),ipLink=txt(IP_LINK),anchor=el('A',ipLink);
anchor.href='/web/setting/lannetset';
const toast=el('DIV',ipLead,anchor);
const wanTitle=txt('前往上网设置配置');
const wanBody=txt('为保证正常上网，请在 “常用设置” - “上网设置” .');
const wanCheckbox=txt('不再提示');
const wanButton=txt('前往上网配置设置');
const cancel=txt('Отменить');
const wanModal=el('DIV',el('HEADER',wanTitle),el('P',wanBody),
                    el('LABEL',wanCheckbox),el('BUTTON',wanButton),el('BUTTON',cancel));
const emptyWan=txt('还没有策略加入');
const meshPrompt=txt('搜索并添加Mesh节点时，请先到Wi-Fi设置页面，开启5G Wi-Fi。');
const meshButton=txt('去开启');
const meshModal=el('DIV',el('P',meshPrompt),el('BUTTON',meshButton));
const otherCheckbox=txt('不再提示'),otherButton=txt('前往上网配置设置');
const other=el('DIV',el('LABEL',otherCheckbox),el('BUTTON',otherButton));
const codeText=txt('还没有策略加入'),styleText=txt('还没有策略加入');
const code=el('SCRIPT',codeText),style=el('STYLE',styleText);
const userInput=txt('为保证正常上网，请在 “常用设置” - “上网设置” .');
const textarea=el('TEXTAREA',userInput);
const dualConflict=txt('此功能与双WAN功能冲突，若想使用，请您先关闭双WAN功能');
const lanHint=txt('请选择需要聚合的两个LAN口');
const base=el('BODY',toast,wanModal,el('TABLE',el('TD',emptyWan)),meshModal,other,code,style,textarea,
    el('DIV',dualConflict),el('DIV',lanHint));
const document={body:base,readyState:'complete',querySelector(s){assert.equal(s,'.dual-wan-wrapper');return null;},
    createTreeWalker(root){let list=[];function walk(n){for(const x of n.children||[]){
        if(x.nodeType===3)list.push(x);else walk(x);}}walk(root);let i=0;return {nextNode(){return list[i++]||null;}};},
    addEventListener(){throw Error('unexpected document listener');}};
const NodeFilter={SHOW_TEXT:4};let notify;
class MutationObserver{constructor(f){notify=f;}observe(target,options){
    assert.equal(target,base);assert(options.subtree&&options.characterData&&options.childList);}}
new Function('document','NodeFilter','MutationObserver',src)(document,NodeFilter,MutationObserver);
assert.equal(ipLead.nodeValue,tr('Обнаружен конфликт IP-адресов с вышестоящим роутером. ',
                                'An IP address conflict with the upstream router was detected. '));
assert.equal(ipLink.nodeValue,tr('Измените диапазон IP-адресов локальной сети (LAN)',
                                'Change the LAN IP address range'));
assert.equal(anchor.href,'/web/setting/lannetset');
assert.equal(wanTitle.nodeValue,tr('Настройка подключения к Интернету','Internet connection settings'));
assert.equal(wanBody.nodeValue,tr('Для корректной работы Интернета настройте подключение в разделе «Настройки → Интернет».',
                                'To ensure Internet access, configure the connection under Settings → Internet.'));
assert.equal(wanCheckbox.nodeValue,tr('Больше не показывать',"Don't show again"));
assert.equal(wanButton.nodeValue,tr('Перейти к настройкам','Go to settings'));
assert.equal(cancel.nodeValue,'Отменить');
assert.equal(otherCheckbox.nodeValue,'不再提示');
assert.equal(otherButton.nodeValue,'前往上网配置设置');
assert.equal(emptyWan.nodeValue,tr('Правила маршрутизации WAN ещё не добавлены',
                                   'No WAN routing rules have been added yet'));
assert.equal(meshPrompt.nodeValue,tr('Чтобы добавить Mesh-узел, откройте настройки Wi-Fi и включите сеть 5 ГГц.',
                                     'To add a Mesh node, open Wi-Fi settings and enable 5 GHz Wi-Fi.'));
assert.equal(meshButton.nodeValue,tr('Настройки','Settings'));
assert.equal(codeText.nodeValue,'还没有策略加入');
assert.equal(styleText.nodeValue,'还没有策略加入');
assert.equal(userInput.nodeValue,'为保证正常上网，请在 “常用设置” - “上网设置” .');
assert.equal(dualConflict.nodeValue,tr('Эта функция недоступна при включённом Dual WAN. Сначала отключите Dual WAN.',
                                      'This feature is unavailable while Dual WAN is enabled. Disable Dual WAN first.'));
assert.equal(lanHint.nodeValue,tr('Выберите два LAN-порта для агрегации',
                                 'Select two LAN ports for aggregation'));
// An asynchronously inserted modal must be handled without altering click handlers.
const lateTitle=txt('前往上网设置配置'), lateBody=txt('为保证正常上网，请在“常用设置”-“上网设置”。');
const lateCheck=txt('不再提示'),lateButton=txt('前往上网配置设置');
const late=el('DIV',el('HEADER',lateTitle),el('P',lateBody),el('LABEL',lateCheck),el('BUTTON',lateButton));
base.appendChild(late);notify([{target:late}]);
assert.equal(lateCheck.nodeValue,tr('Больше не показывать',"Don't show again"));
assert.equal(lateButton.nodeValue,tr('Перейти к настройкам','Go to settings'));
assert.equal(lateBody.nodeValue,tr('Для корректной работы Интернета настройте подключение в разделе «Настройки → Интернет».',
                                 'To ensure Internet access, configure the connection under Settings → Internet.'));
// Reruns must be idempotent: no repeated punctuation and no secondary updates.
const before=base.textContent;notify([{target:base}]);assert.equal(base.textContent,before);
console.log('OK '+lang);
'''
        js=SCRIPT.read_text('utf-8').split('<script type="text/javascript">',1)[1].split('</script>',1)[0]
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                result=subprocess.run(['node','-e',harness,lang],input=js.replace('<%=be65_v85_lang%>',lang),
                                      encoding='utf-8',text=True,capture_output=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('OK '+lang,result.stdout)

if __name__=='__main__':unittest.main()
