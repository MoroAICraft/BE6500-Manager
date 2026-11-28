"""v87 minimal display-only WAN, IPv6 and VPN help strings. No router access."""
from __future__ import annotations
import hashlib
from pathlib import Path
import shutil
import subprocess
import unittest
from be6500 import embedded_ruen_v11 as embedded

ROOT=Path(__file__).resolve().parents[1]
JS_SOURCE=ROOT/'resources/dynamic_messages_v85.txt'
H=lambda x: hashlib.sha256(x).hexdigest()
V86_GJS_SHA='584f0f17fe39a1a3e547d3fcbe7dba17ee68b060ac01595c43608b12a8f52de4'
V86_GJS_LEN=78964
V86_STARTUP_SHA='80478389b9150d6388db67b7bb6b28c09a61ab3bbc914583a80d22d232f1f8bc'
ORIGINAL_PREFIX_LEN=67083
ORIGINAL_PREFIX_SHA='b92151dfd6c3a691402128995608f7cc94158f30f31cbcc5679112a70bc78dcc'
OTHERS={
    'ru':'96d55e4436bc045edbf0692837df9fb2ee539cd3e2cec24b05eb1bf010339b63',
    'en':'220afc99b1796530e5a6a9e8c5883069a534ca40f4b4b38af05ce836ec8da214',
    'sysinfo':'a9ca3972e022922fe8b5cd8e26b322e5467eb50390277d7facf2734f10f06b48',
    'sysinfo_ap':'c1cd02fcdea83e1c062e96c8222a64a3eb8565082dc9f29f81f9a7fe26f5c44d',
    'index':'2f7d002aaaebfaa8e6ebcd67f98890962c17294bbb9d6ef04c8bc1ae4094d67d',
    'apindex':'e8aa9dbfceeb367be997ef91f8a1f9d9bf2ed4b011ef21da98afe21074362f0c',
    'wifi':'ca154426e0cf7a994fcd8b87cb5ec7d0122715b4522a32bcbfbf4cc097b351a3',
    'dualwan':'148da2365475665a70a5ea73f6b64244a859813c6c4e624af2f007fd88412c2d',
}

class FinalDisplayFix(unittest.TestCase):
    def test_only_one_payload_modified_and_f19_logic_stays_identical(self):
        package=embedded.load_approved()
        self.assertEqual(package.digest,embedded.APPROVED_V87_TEXT_DIGEST)
        self.assertNotEqual(H(package.files['gjs']),V86_GJS_SHA)
        self.assertEqual(H(package.files['gjs'][:ORIGINAL_PREFIX_LEN]),ORIGINAL_PREFIX_SHA)
        self.assertTrue(package.files['gjs'].endswith(JS_SOURCE.read_bytes()))
        for name,sha in OTHERS.items():
            with self.subTest(payload=name): self.assertEqual(H(package.files[name]),sha)
        self.assertEqual(package.startup.count(b'mount -o bind'),5)
        new_gjs_sha=H(package.files['gjs'])
        self.assertEqual(package.startup.decode('utf-8').count(new_gjs_sha),4)
        self.assertIn(f'{len(package.files["gjs"])}:0:0:1',package.startup.decode('utf-8'))
        reverted=(package.startup.decode('utf-8').replace(new_gjs_sha,V86_GJS_SHA)
                  .replace(f'{len(package.files["gjs"])}:0:0:1',f'{V86_GJS_LEN}:0:0:1'))
        self.assertEqual(H(reverted.encode('utf-8')),V86_STARTUP_SHA)

    def test_only_exact_visible_text_and_original_language_guard(self):
        s=JS_SOURCE.read_text(encoding='utf-8')
        for marker in ('未检测到网络','自适应功能可以自动判断接入网口',
                       '未开启','服务器地址可以是域名或IP地址',
                       '游戏网口的优先转发特性将无法生效',
                       'Сеть не обнаружена','No network detected',
                       'IPv6 (отключён)','IPv6 (disabled)',
                       'Адрес VPN-сервера','The VPN server address'):
            with self.subTest(marker=marker):self.assertIn(marker,s)
        self.assertIn('if be65_v85_lang == "ru" or be65_v85_lang == "en" then',s)
        self.assertIn('SCRIPT|STYLE|TEXTAREA|OPTION',s)
        self.assertEqual(s.count('<script type="text/javascript">'),1)
        self.assertEqual(s.count('</script>'),1)
        for forbidden in ('XMLHttpRequest','fetch(','$.ajax','innerHTML =','uci set',
                          'nvram set','localStorage','window.location=','eval(',
                          'addEventListener("click"','document.write'):
            with self.subTest(forbidden=forbidden):self.assertNotIn(forbidden,s)

    @unittest.skipUnless(shutil.which('node'),'Optional Node.js mock DOM tests')
    def test_languages_dynamic_messages_and_unrelated_text(self):
        harness=r'''
"use strict";
const assert=require('assert');
const src=require('fs').readFileSync(0,'utf8');
const lang=process.argv[1],tr=(ru,en)=>lang==='ru'?ru:en;
const txt=v=>({nodeType:3,nodeName:'#text',nodeValue:v,parentNode:null,
               get textContent(){return this.nodeValue;}});
function el(name,...children){const o={nodeType:1,nodeName:name,parentNode:null,children:[],
    get textContent(){return this.children.map(x=>x.textContent||'').join('');},
    appendChild(x){x.parentNode=this;this.children.push(x);return x;}};
    children.forEach(x=>o.appendChild(x));return o;}
const wanNoNet=txt('未检测到网络，请用网线将猫连接到路由器的任一网口');
const wanAuto=txt('WAN/LAN 自适应功能可以自动判断接入网口的设备是WAN设备还是LAN设备，并相应地配置端口的工作模式');
const wanSplit=txt('自适应功能可以自动判断接入网口的设备是WAN设备还是LAN设备，并相应地配置端口的工作模式');
const ipv6=txt('IPv4（DHCP）+ IPv6（未开启）');
const ipv6Second=txt('IPv6 ('),ipv6Single=txt('未开启'),ipv6End=txt(')');
const unrelatedDisabled=txt('未开启');
const vpn1=txt('2.服务器地址可以是域名或IP地址，具体由服务商提供。');
const vpn2=txt('3.开启VPN功能后，游戏网口的优先转发特性将无法生效。');
const codeText=txt('2.服务器地址可以是域名或IP地址，具体由服务商提供。');
const customInput=txt('未检测到网络，请用网线将猫连接到路由器的任一网口');
const button=txt('Сохранить');
const body=el('BODY',el('DIV',wanNoNet),el('DIV',wanAuto),el('DIV',txt('WAN/LAN '),wanSplit),
              el('DIV',ipv6),el('DIV',ipv6Second,el('SPAN',ipv6Single),ipv6End),
              el('DIV',unrelatedDisabled),el('DIV',vpn1),el('DIV',vpn2),
              el('SCRIPT',codeText),el('TEXTAREA',customInput),el('BUTTON',button));
const document={body,readyState:'complete',querySelector(s){assert.equal(s,'.dual-wan-wrapper');return null;},
    createTreeWalker(root){let list=[];function visit(n){for(const x of n.children||[]){
        if(x.nodeType===3)list.push(x);else visit(x);}}visit(root);let i=0;
        return {nextNode(){return list[i++]||null;}};},
    addEventListener(){throw Error('unexpected document event registration');}};
const NodeFilter={SHOW_TEXT:4};let notify;
class MutationObserver{constructor(f){notify=f;}observe(target,options){
    assert.equal(target,body);assert(options.subtree&&options.childList&&options.characterData);}}
new Function('document','NodeFilter','MutationObserver',src)(document,NodeFilter,MutationObserver);
assert.equal(wanNoNet.nodeValue,tr('Сеть не обнаружена. Подключите модем сетевым кабелем к любому порту роутера.',
                                  'No network detected. Connect the modem to any router port with an Ethernet cable.'));
assert.equal(wanAuto.nodeValue,tr('Автоопределение WAN/LAN распознаёт устройство WAN или LAN и настраивает режим порта.',
                                  'WAN/LAN auto-detection identifies WAN or LAN devices and configures the port mode.'));
assert.equal(wanSplit.nodeValue,tr('автоматически распознаёт устройство WAN или LAN и настраивает режим порта.',
                                   'automatically identifies WAN or LAN devices and configures the port mode.'));
assert.equal(ipv6.nodeValue,tr('IPv4（DHCP）+ IPv6 (отключён)','IPv4（DHCP）+ IPv6 (disabled)'));
assert.equal(ipv6Single.nodeValue,tr('отключён','disabled'));
assert.equal(unrelatedDisabled.nodeValue,'未开启');
assert.equal(vpn1.nodeValue,tr('2.Адрес VPN-сервера может быть доменным именем или IP-адресом; его предоставляет поставщик VPN.',
                               '2.The VPN server address may be a domain name or an IP address, as provided by the VPN provider.'));
assert.equal(vpn2.nodeValue,tr('3.После включения VPN приоритетная передача трафика игрового порта будет недоступна.',
                               '3.When VPN is enabled, traffic prioritization for the gaming port will not work.'));
assert.equal(codeText.nodeValue,'2.服务器地址可以是域名或IP地址，具体由服务商提供。');
assert.equal(customInput.nodeValue,'未检测到网络，请用网线将猫连接到路由器的任一网口');
assert.equal(button.nodeValue,'Сохранить');
// Newly inserted content on a real page is processed by the same MutationObserver.
const late=txt('3.开启VPN功能后，游戏网口的优先转发特性将无法生效。');
const wrapper=el('DIV',late);body.appendChild(wrapper);notify([{target:wrapper}]);
assert.equal(late.nodeValue,vpn2.nodeValue);
// Repeating the mutation does not alter already-translated content.
const before=body.textContent;notify([{target:body}]);assert.equal(body.textContent,before);
console.log('OK '+lang);
'''
        source=JS_SOURCE.read_text(encoding='utf-8').split('<script type="text/javascript">',1)[1].split('</script>',1)[0]
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                result=subprocess.run(['node','-e',harness,lang],input=source.replace('<%=be65_v85_lang%>',lang),
                                      text=True,encoding='utf-8',capture_output=True,timeout=20)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('OK '+lang,result.stdout)

if __name__=='__main__': unittest.main()
