"""Display-only Dual WAN / QoS / VPN tests. No router access, writes or firmware edits."""
from __future__ import annotations
import hashlib
from pathlib import Path
import shutil
import subprocess
import unittest
from be6500 import embedded_ruen_v11 as embedded
from be6500 import ruen_v11_trial as trial

ROOT=Path(__file__).resolve().parents[1]
H=lambda data: hashlib.sha256(data).hexdigest()
OLD_PREFIX_SHA='b92151dfd6c3a691402128995608f7cc94158f30f31cbcc5679112a70bc78dcc'
OLD_PREFIX_SIZE=67083
V84_DIGEST='223eecfac63be4c8d4b15c545f00097e8c4d9000efd0c32d28c82237d1faa97d'
OLD_GJS_SHA='3a6ae1cb849c5aa6ce73cfa9f92167c096f8685ce1f6cb74f4f03cb1c7a6d969'

class TranslationSafety(unittest.TestCase):
    def test_only_gjs_payload_changed_since_v84_and_no_other_payload(self):
        pkg=embedded.load_approved()
        self.assertEqual(set(pkg.files),set(trial.UPLOAD))
        self.assertNotEqual(pkg.digest,V84_DIGEST)
        self.assertEqual(H(pkg.files['gjs'][:OLD_PREFIX_SIZE]),OLD_PREFIX_SHA)
        self.assertEqual(pkg.files['gjs'][OLD_PREFIX_SIZE:],(ROOT/'resources/dynamic_messages_v85.txt').read_bytes())
        self.assertEqual(pkg.startup.count(b'mount -o bind'),5)
        self.assertEqual(pkg.startup.decode().count(H(pkg.files['gjs'])),4)
        self.assertNotIn(OLD_GJS_SHA,pkg.startup.decode())
        self.assertIn(f'{len(pkg.files["gjs"])}:0:0:1',pkg.startup.decode())
        # Reversing only the four new g.js hashes and its length must
        # restore the exact previous F19 startup script byte-for-byte.
        normalized=(pkg.startup.decode('utf-8')
                    .replace(H(pkg.files['gjs']),OLD_GJS_SHA)
                    .replace(f'{len(pkg.files["gjs"])}:0:0:1','70826:0:0:1'))
        self.assertEqual(H(normalized.encode('utf-8')),
            'a71a128e8cbd3d47e0ac81759db208e6c12530fd339b45c0ecca7843efe278a8')
        # Original v84 package preserves every other asset: pinned baseline hashes.
        unchanged={
            'ru':'96d55e4436bc045edbf0692837df9fb2ee539cd3e2cec24b05eb1bf010339b63',
            'en':'220afc99b1796530e5a6a9e8c5883069a534ca40f4b4b38af05ce836ec8da214',
            'sysinfo':'a9ca3972e022922fe8b5cd8e26b322e5467eb50390277d7facf2734f10f06b48',
            'sysinfo_ap':'c1cd02fcdea83e1c062e96c8222a64a3eb8565082dc9f29f81f9a7fe26f5c44d',
            'index':'2f7d002aaaebfaa8e6ebcd67f98890962c17294bbb9d6ef04c8bc1ae4094d67d',
            'apindex':'e8aa9dbfceeb367be997ef91f8a1f9d9bf2ed4b011ef21da98afe21074362f0c',
            'wifi':'ca154426e0cf7a994fcd8b87cb5ec7d0122715b4522a32bcbfbf4cc097b351a3',
            'dualwan':'148da2365475665a70a5ea73f6b64244a859813c6c4e624af2f007fd88412c2d',
        }
        for name,h in unchanged.items():
            with self.subTest(name=name):self.assertEqual(H(pkg.files[name]),h)

    def test_display_only_and_chinese_bypass(self):
        s=(ROOT/'resources/dynamic_messages_v85.txt').read_text(encoding='utf-8')
        self.assertIn('if be65_v85_lang == "ru" or be65_v85_lang == "en" then',s)
        self.assertIn("document.querySelector('.dual-wan-wrapper')",s)
        for phrase in ('修改端口设置','配置生效过程中连接在路由器上','QoS智能限速服务',
                       '确认保存吗','设置中','确认是否关闭双WAN功能','保存成功',
                       '中进行WAN口配置','请您?先关闭双WAN功能','搜索并添加Mesh节点时'):
            self.assertIn(phrase,s)
        for forbidden in ('XMLHttpRequest','fetch(','$.ajax','eval(','window.location=',
                          'uci set','nvram set','innerHTML =','firewall.be6500','addEventListener("click"',
                          'document.write','localStorage','location.replace('):
            self.assertNotIn(forbidden,s)
        self.assertEqual(s.count('<script'),1)
        self.assertEqual(s.count('</script>'),1)

    @unittest.skipUnless(shutil.which('node'),'Node.js optional browser behavior tests')
    def test_dynamic_dialogs_both_languages_and_unrelated_pages(self):
        # A minimal mocked DOM, including dynamic add/remove, script text and
        # re-renders. It checks that only text nodes change, not handlers.
        harness=r'''
"use strict";
const assert=require('assert');
const src=require('fs').readFileSync(0,'utf8');
const lang=process.argv[1];
const expected=(ru,en)=>lang==='ru'?ru:en;
const txt=v=>({nodeType:3,nodeName:'#text',nodeValue:v,parentNode:null,get textContent(){return this.nodeValue;}});
function el(name,...kids){
  const e={nodeType:1,nodeName:name,parentNode:null,children:[],
    get textContent(){return this.children.map(c=>c.textContent||'').join('');},
    appendChild(c){c.parentNode=this;this.children.push(c);return c;}};
  kids.forEach(c=>e.appendChild(c));return e;
}
const dualWarning=txt('此功能与双WAN功能冲突，若想使用，请您先关闭双WAN功能');
const shorterWarning=txt('此功能与双WAN功能冲突，若想使用，请先关闭双WAN功能');
const portTail=txt('中进行WAN口配置');
const title=txt('修改端口设置');
const body=txt('配置生效过程中连接在路由器上的有线设备会短暂断开网络，且以下功能会无法使用：');
const vpn=txt('1. 此路由已生效的VPN服务');
const qos=txt('2. QoS智能限速服务');
const autoPort=txt('3. WAN/LAN口自适应功能');
const confirm=txt('确认保存吗?');
const settingTitle=txt('设置中');
const settingBody=txt('设置中，请稍等...');
const disable=txt('确认是否关闭双WAN功能');
const saved=txt('保存成功');
const untouchedCode=txt('确认保存吗?');
const codeNode=el('SCRIPT',untouchedCode);
const unrelatedInput=txt('用户输入：设置中');
const meshText=txt('搜索并添加Mesh节点时，请先到Wi-Fi设置页面，开启5G Wi-Fi。');
const meshButton=txt('去开启');
const otherButton=txt('去开启');
const bodyEl=el('BODY',el('DIV',dualWarning),el('DIV',shorterWarning),
    el('DIV',portTail),el('DIV',title),el('P',body),el('P',vpn),el('P',qos),el('P',autoPort),
    el('P',confirm),el('DIV',settingTitle),el('DIV',settingBody),el('P',disable),el('DIV',saved),
    codeNode,el('DIV',unrelatedInput),el('DIV',el('SPAN',meshText),el('BUTTON',meshButton)),el('BUTTON',otherButton));
let dualPage = true;
const document={body:bodyEl, readyState:'complete',
    querySelector(selector){assert.equal(selector,'.dual-wan-wrapper');return dualPage ? {} : null;},
    createTreeWalker(root){let nodes=[];
       function visit(node){for(const k of node.children||[]){if(k.nodeType===3)nodes.push(k);else visit(k);}}
       visit(root);let i=0;return {nextNode(){return nodes[i++]||null;}};},
    addEventListener(){throw new Error('unexpected listener registration');}};
const NodeFilter={SHOW_TEXT:4};let notify=null;
class MutationObserver{constructor(fn){notify=fn;}observe(target,opts){assert.equal(target,bodyEl);assert(opts.subtree&&opts.childList&&opts.characterData);}}
new Function('document','NodeFilter','MutationObserver',src)(document,NodeFilter,MutationObserver);
const conflict=expected('Эта функция недоступна при включённом Dual WAN. Сначала отключите Dual WAN.',
    'This feature is unavailable while Dual WAN is enabled. Disable Dual WAN first.');
assert.equal(dualWarning.nodeValue,conflict);assert.equal(shorterWarning.nodeValue,conflict);
assert.equal(portTail.nodeValue,'.');
assert.equal(title.nodeValue,expected('Изменение настроек портов','Change port settings'));
assert.equal(body.nodeValue,expected('При применении настроек проводные устройства могут ненадолго потерять связь с роутером. Следующие функции станут недоступны:',
   'Applying these settings may briefly disconnect wired devices. The following features will become unavailable:'));
assert.equal(vpn.nodeValue,expected('1. Активные VPN-службы роутера','1. Active VPN services on this router'));
assert.equal(qos.nodeValue,expected('2. Интеллектуальное ограничение скорости QoS','2. Smart QoS speed limiting'));
assert.equal(autoPort.nodeValue,expected('3. Автоматическое определение портов WAN/LAN','3. Automatic WAN/LAN port detection'));
assert.equal(confirm.nodeValue,expected('Сохранить изменения?','Save changes?'));
assert.equal(settingTitle.nodeValue,expected('Применение настроек','Applying settings'));
assert.equal(settingBody.nodeValue,expected('Применение настроек. Пожалуйста, подождите…','Applying settings. Please wait…'));
assert.equal(disable.nodeValue,expected('Отключить Dual WAN?','Disable Dual WAN?'));
assert.equal(saved.nodeValue,expected('Настройки успешно сохранены','Settings saved successfully'));
assert.equal(untouchedCode.nodeValue,'确认保存吗?');
assert.equal(unrelatedInput.nodeValue,'用户输入：设置中');
assert.equal(meshText.nodeValue,expected('Чтобы добавить Mesh-узел, откройте настройки Wi-Fi и включите сеть 5 ГГц.',
    'To add a Mesh node, open Wi-Fi settings and enable 5 GHz Wi-Fi.'));
assert.equal(meshButton.nodeValue,expected('Настройки','Settings'));
assert.equal(otherButton.nodeValue,'去开启');
const dynamicPrompt=txt('确认保存吗？');const inserted=el('DIV',dynamicPrompt);
bodyEl.appendChild(inserted);notify([{target:inserted}]);
assert.equal(dynamicPrompt.nodeValue,expected('Сохранить изменения?','Save changes?'));
// On a different page, generic messages MUST NOT be translated, while
// the distinctive conflict warning (QoS/VPN) still is.
dualPage=false;
const generic=txt('设置中');const conflictOther=txt('此功能与双WAN功能冲突，若想使用，请您先关闭双WAN功能');
const unrelated=el('DIV',generic,conflictOther);bodyEl.appendChild(unrelated);notify([{target:unrelated}]);
assert.equal(generic.nodeValue,'设置中');assert.equal(conflictOther.nodeValue,conflict);
// Idempotent: repeating observer callbacks cannot modify already translated text.
const old=bodyEl.textContent;notify([{target:bodyEl}]);assert.equal(bodyEl.textContent,old);
console.log('OK '+lang);
'''
        snippet=(ROOT/'resources/dynamic_messages_v85.txt').read_text('utf-8')
        js=snippet.split('<script type="text/javascript">',1)[1].split('</script>',1)[0]
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                result=subprocess.run(['node','-e',harness,lang],input=js.replace('<%=be65_v85_lang%>',lang),
                    text=True,encoding='utf-8',capture_output=True,timeout=20)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('OK '+lang,result.stdout)

if __name__=='__main__': unittest.main()
