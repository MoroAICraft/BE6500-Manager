"""v85 RC FIX1: only the LAN port aggregation visible sentence changes.

This test never contacts a router. The optional Node test mocks a tiny DOM and
simulates original, dynamically inserted, and unrelated-page text nodes.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import shutil
import subprocess
import unittest
from be6500 import embedded_ruen_v11 as embedded
from be6500 import ruen_v11_trial as trial

ROOT=Path(__file__).resolve().parents[1]
H=lambda v:hashlib.sha256(v).hexdigest()
BEFORE_GJS='b0c742d74b23ee3b361de0005383da62f1fa2d35c9cd11ef901dfec6999f0876'
BEFORE_GJS_LEN=74258
BEFORE_STARTUP_SHA='0924547817d64fb841f59ed61c88014a84614fe26ba5cdbecedc79cd78c2def0'
BEFORE_DIGEST='9d60f6b66dcc528bd5c0c25bb1b7624c30df144cacde59c750694f3f4748722f'
OLD_PREFIX_SHA='b92151dfd6c3a691402128995608f7cc94158f30f31cbcc5679112a70bc78dcc'
OLD_PREFIX_SIZE=67083
UNCHANGED={
    'ru':'96d55e4436bc045edbf0692837df9fb2ee539cd3e2cec24b05eb1bf010339b63',
    'en':'220afc99b1796530e5a6a9e8c5883069a534ca40f4b4b38af05ce836ec8da214',
    'sysinfo':'a9ca3972e022922fe8b5cd8e26b322e5467eb50390277d7facf2734f10f06b48',
    'sysinfo_ap':'c1cd02fcdea83e1c062e96c8222a64a3eb8565082dc9f29f81f9a7fe26f5c44d',
    'index':'2f7d002aaaebfaa8e6ebcd67f98890962c17294bbb9d6ef04c8bc1ae4094d67d',
    'apindex':'e8aa9dbfceeb367be997ef91f8a1f9d9bf2ed4b011ef21da98afe21074362f0c',
    'wifi':'ca154426e0cf7a994fcd8b87cb5ec7d0122715b4522a32bcbfbf4cc097b351a3',
    'dualwan':'148da2365475665a70a5ea73f6b64244a859813c6c4e624af2f007fd88412c2d',
}

class LANFix1(unittest.TestCase):
    def test_exact_one_approved_payload_changes(self):
        p=embedded.load_approved()
        self.assertEqual(set(p.files),set(trial.UPLOAD))
        self.assertNotEqual(p.digest,BEFORE_DIGEST)
        self.assertEqual(p.files['gjs'][-len((ROOT/'resources/dynamic_messages_v85.txt').read_bytes()):],
                         (ROOT/'resources/dynamic_messages_v85.txt').read_bytes())
        self.assertEqual(H(p.files['gjs'][:OLD_PREFIX_SIZE]),OLD_PREFIX_SHA)
        for name,value in UNCHANGED.items():
            with self.subTest(name=name):self.assertEqual(H(p.files[name]),value)
        self.assertEqual(p.startup.count(b'mount -o bind'),5)
        self.assertEqual(p.startup.decode('utf-8').count(H(p.files['gjs'])),4)
        self.assertIn(f'{len(p.files["gjs"])}:0:0:1',p.startup.decode('utf-8'))
        reversed_script=(p.startup.decode('utf-8')
                         .replace(H(p.files['gjs']),BEFORE_GJS)
                         .replace(f'{len(p.files["gjs"])}:0:0:1',f'{BEFORE_GJS_LEN}:0:0:1'))
        self.assertEqual(H(reversed_script.encode('utf-8')),BEFORE_STARTUP_SHA)

    def test_only_user_visible_ui_text_uses_narrow_exact_phrase(self):
        script=(ROOT/'resources/dynamic_messages_v85.txt').read_text('utf-8')
        self.assertIn('请选择\\s*需要聚合的两个\\s*LAN\\s*口',script)
        self.assertIn('Выберите два LAN-порта для агрегации',script)
        self.assertIn('Select two LAN ports for aggregation',script)
        self.assertIn('if be65_v85_lang == "ru" or be65_v85_lang == "en" then',script)
        self.assertIn('SCRIPT|STYLE|TEXTAREA|OPTION',script)
        self.assertIn('changed.replace(lanPortsCN, lanPortsText)',script)
        self.assertIn('var trigger = /',script)
        self.assertIn('|请选择|',script)
        self.assertEqual(script.count('<script type="text/javascript">'),1)
        self.assertEqual(script.count('</script>'),1)
        for forbidden in ('XMLHttpRequest','fetch(','$.ajax','innerHTML =','uci set',
                          'nvram set','localStorage','window.location=','eval(',
                          'addEventListener("click"', 'document.write'):
            self.assertNotIn(forbidden,script)

    @unittest.skipUnless(shutil.which('node'),'optional Node.js browser behavior tests')
    def test_russian_english_dynamic_and_unrelated_text(self):
        js=(ROOT/'resources/dynamic_messages_v85.txt').read_text('utf-8').split(
              '<script type="text/javascript">',1)[1].split('</script>',1)[0]
        harness=r'''
"use strict";
const assert=require('assert');
const src=require('fs').readFileSync(0,'utf8');
const lang=process.argv[1];const tr=(ru,en)=>lang==='ru'?ru:en;
const txt=(v)=>({nodeType:3,nodeName:'#text',nodeValue:v,parentNode:null,
    get textContent(){return this.nodeValue;}});
function el(name,...kids){const e={nodeType:1,nodeName:name,parentNode:null,children:[],
    get textContent(){return this.children.map(c=>c.textContent||'').join('');},
    appendChild(c){c.parentNode=this;this.children.push(c);return c;}};
    kids.forEach(k=>e.appendChild(k));return e;}
const prompt=txt('请选择需要聚合的两个LAN口');
const variant=txt('请选择需要聚合的两个 LAN 口。');
const unrelated=txt('Настройки остальных функций не изменились。');
const userText=txt('请选择需要聚合的两个LAN口');
const codeText=txt('请选择需要聚合的两个LAN口');
const button=txt('Сохранить');
const base=el('BODY',el('DIV',prompt),el('DIV',variant),el('DIV',unrelated),
    el('TEXTAREA',userText),el('SCRIPT',codeText),el('BUTTON',button));
let dualPage=false; // Not necessarily enabled while LAN aggregation is configured.
const document={body:base,readyState:'complete',querySelector(selector){
    assert.equal(selector,'.dual-wan-wrapper');return dualPage?{}:null;},
    createTreeWalker(root){let list=[];function visit(n){for(const x of n.children||[]){
        if(x.nodeType===3)list.push(x);else visit(x);}}visit(root);let i=0;
        return {nextNode(){return list[i++]||null;}};},
    addEventListener(){throw Error('unexpected event registration');}};
const NodeFilter={SHOW_TEXT:4};let notify=null;
class MutationObserver{constructor(cb){notify=cb;}observe(target,opts){
    assert.equal(target,base);assert(opts.subtree&&opts.childList&&opts.characterData);}}
new Function('document','NodeFilter','MutationObserver',src)(document,NodeFilter,MutationObserver);
const expected=tr('Выберите два LAN-порта для агрегации',
                  'Select two LAN ports for aggregation');
assert.equal(prompt.nodeValue,expected);
assert.equal(variant.nodeValue,expected);
assert.equal(unrelated.nodeValue,'Настройки остальных функций не изменились。');
assert.equal(userText.nodeValue,'请选择需要聚合的两个LAN口');
assert.equal(codeText.nodeValue,'请选择需要聚合的两个LAN口');
assert.equal(button.nodeValue,'Сохранить');
const later=txt('请选择需要聚合的两个LAN口');const element=el('DIV',later);
base.appendChild(element);notify([{target:element}]);assert.equal(later.nodeValue,expected);
const before=base.textContent;notify([{target:base}]);assert.equal(base.textContent,before);
const mesh=txt('搜索并添加Mesh节点时，请先到Wi-Fi设置页面，开启5G Wi-Fi。');
const other=el('DIV',mesh);base.appendChild(other);notify([{target:other}]);
assert.equal(mesh.nodeValue,tr('Чтобы добавить Mesh-узел, откройте настройки Wi-Fi и включите сеть 5 ГГц.',
                              'To add a Mesh node, open Wi-Fi settings and enable 5 GHz Wi-Fi.'));
const conflict=txt('此功能与双WAN功能冲突，若想使用，请您先关闭双WAN功能');
const conflictWrap=el('DIV',conflict);base.appendChild(conflictWrap);notify([{target:conflictWrap}]);
assert.equal(conflict.nodeValue,tr('Эта функция недоступна при включённом Dual WAN. Сначала отключите Dual WAN.',
                                  'This feature is unavailable while Dual WAN is enabled. Disable Dual WAN first.'));
console.log('OK '+lang);
'''
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                proc=subprocess.run(['node','-e',harness,lang], input=js.replace('<%=be65_v85_lang%>',lang),
                     encoding='utf-8',text=True,capture_output=True,timeout=20)
                self.assertEqual(proc.returncode,0,proc.stderr)
                self.assertIn('OK '+lang,proc.stdout)

if __name__=='__main__':unittest.main()
