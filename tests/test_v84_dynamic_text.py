"""Regression: v84 Mesh and Dual WAN hints remain within v85 text-only patch.

No tests connect to a router, alter SSH, make network requests or change firmware.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import shutil
import subprocess
import unittest

from be6500 import embedded_ruen_v11 as embedded
from be6500.ruen_v11_trial import UPLOAD
from be6500.ruen_v11_persistent_review_f7 import APPROVED_V11_DIGEST

ROOT = Path(__file__).resolve().parents[1]
H = lambda data: hashlib.sha256(data).hexdigest()
OLD_GJS_SHA = 'b92151dfd6c3a691402128995608f7cc94158f30f31cbcc5679112a70bc78dcc'
OLD_GJS_SIZE = 67083
OLD_DIGEST = '447fd755a94b4bd6499320881792fadfe94eaef83a4f64cd9689946a8acdad17'

# Other sensitive files are pinned to verified digests. v89 changes only
# the SSH guard classification and installer acceptance of the known six-X variant.
PINNED_UNCHANGED = {
    'be6500/gui.py': '89a4620773c5f3a177f6ef3e903b2954fc5df04624ada8ebd3c1ed2e492e1024',
    'be6500/ssh_persist_action.py': '5219550cd6b477434e6b5702af895615e434ea559dd453cf94933b99cc062e5b',
    'be6500/ssh_persistence.py': 'abfffa74a2649d49e2a8b1390e920d1a4db0e88886e77d44fab015c4667534a3',
    'be6500/ssh_client.py': '9e8999bbd0d8c6ed8512ffca76aa4d33bea9ca2aaaad259dbaaae93b997c9264',
    'be6500/ssh_key_generation_v83.py': '6d9a78f739f3d9772415edca0813073a16f2adf9bbac760b9cbf63ffeee7ee1d',
    'be6500/flash_health.py': '6fc5f38c05a4e272f6e32b7ab709b731d7a8bdbbc5a0dae6a6ebd278676c26d7',
    'be6500/xmir_safe_cleanup_v78.py': '87a3d6837bfcf223f9f980078724852e2f8ab6e8b98a695e1e63e85a55dc3fc4',
    'be6500/ruen_v11_clean_release.py': 'c724657edafdf1fecf597f6fe617390f5234d5412a51ebb648e3c8c1d1d8341e',
    'be6500/ruen_factory_languages.py': 'a883382761c814257438adf3aa76e3a05a4aac3a9759e41e8d5955bc05eebba7',
}

class DynamicTextV84(unittest.TestCase):
    def test_all_other_program_source_components_unchanged(self):
        for path, digest in PINNED_UNCHANGED.items():
            with self.subTest(path=path):
                self.assertEqual(H((ROOT/path).read_bytes()), digest)

    def test_exact_one_resource_modified(self):
        pack=embedded.load_approved()
        self.assertEqual(set(pack.files),set(UPLOAD))
        self.assertEqual(pack.digest,embedded.APPROVED_V87_TEXT_DIGEST)
        self.assertNotEqual(pack.digest,OLD_DIGEST)
        self.assertEqual(APPROVED_V11_DIGEST,OLD_DIGEST)
        self.assertEqual(H(pack.files['gjs'][:OLD_GJS_SIZE]),OLD_GJS_SHA)
        self.assertEqual(pack.files['gjs'][OLD_GJS_SIZE:],(ROOT/'resources/dynamic_messages_v85.txt').read_bytes())
        self.assertEqual(pack.startup.count(b'mount -o bind'),5)
        new_sha=H(pack.files['gjs'])
        self.assertEqual(pack.startup.decode().count(new_sha),4)
        self.assertNotIn(OLD_GJS_SHA,pack.startup.decode())
        self.assertIn(f'{len(pack.files["gjs"])}:0:0:1',pack.startup.decode())

    def test_existing_mesh_and_dual_wan_messages_ru_en(self):
        snippet=(ROOT/'resources/dynamic_messages_v85.txt').read_text(encoding='utf-8')
        self.assertIn('if be65_v85_lang == "ru" or be65_v85_lang == "en" then',snippet)
        self.assertIn('此功能与双WAN功能冲突',snippet)
        self.assertIn('搜索并添加Mesh节点时',snippet)
        self.assertIn('去开启',snippet)
        for forbidden in ('XMLHttpRequest','fetch(','$.ajax','eval(','window.location=',
                          'uci set','nvram set','innerHTML =','firewall.be6500'):
            self.assertNotIn(forbidden,snippet)
        self.assertEqual(snippet.count('<script'),1)
        self.assertEqual(snippet.count('</script>'),1)

    @unittest.skipUnless(shutil.which('node'), 'Node.js is only used for optional JS behavioral testing')
    def test_dynamic_mutation_ru_and_en_in_browser_mock(self):
        # Mock the tiny DOM API used by the snippet: text nodes and MutationObserver.
        harness=r'''
"use strict";
const assert=require('assert');
const src=require('fs').readFileSync(0,'utf8');
const txt=(v)=>({nodeType:3,nodeName:'#text',nodeValue:v,parentNode:null,get textContent(){return this.nodeValue;}});
function el(name,...kids) {
  const e={nodeType:1,nodeName:name,parentNode:null,children:[],
           get textContent(){return this.children.map(c=>c.textContent||'').join('');},
           appendChild(c){c.parentNode=this;this.children.push(c);return c;}};
  kids.forEach(c=>e.appendChild(c));return e;
}
const warning=txt('此功能与双WAN功能冲突，若想使用，请先关闭双WAN功能');
const meshText=txt('搜索并添加Mesh节点时，请先到Wi-Fi设置页面，开启5G Wi-Fi。');
const meshButton=txt('去开启');
const notMeshButton=txt('去开启');
const codeText=txt('此功能与双WAN功能冲突，若想使用，请先关闭双WAN功能');
const modal=el('DIV',el('P',meshText),el('BUTTON',meshButton));
const body=el('BODY',el('DIV',warning),modal,el('BUTTON',notMeshButton),el('SCRIPT',codeText));
const document={body,readyState:'complete',createTreeWalker(root){
  let nodes=[];function visit(node){for(const kid of node.children||[]){if(kid.nodeType===3)nodes.push(kid);else visit(kid);}}
  visit(root);let i=0;return {nextNode(){return nodes[i++]||null;}};
},addEventListener(){throw new Error('unexpected handler registration')}};
const NodeFilter={SHOW_TEXT:4};
let notify=null;
class MutationObserver{constructor(fn){notify=fn;}observe(target,opts){assert.equal(target,body);assert(opts.subtree&&opts.childList&&opts.characterData)}}
new Function('document','NodeFilter','MutationObserver',src)(document,NodeFilter,MutationObserver);
const ru=process.argv[1]==='ru';
assert.equal(warning.nodeValue,ru?
  'Эта функция недоступна при включённом Dual WAN. Сначала отключите Dual WAN.':
  'This feature is unavailable while Dual WAN is enabled. Disable Dual WAN first.');
assert.equal(meshText.nodeValue,ru?
  'Чтобы добавить Mesh-узел, откройте настройки Wi-Fi и включите сеть 5 ГГц.':
  'To add a Mesh node, open Wi-Fi settings and enable 5 GHz Wi-Fi.');
assert.equal(meshButton.nodeValue,ru?'Настройки':'Settings');
assert.equal(notMeshButton.nodeValue,'去开启');
assert.equal(codeText.nodeValue,'此功能与双WAN功能冲突，若想使用，请先关闭双WAN功能');
const asyncWarning=txt('此功能与双WAN功能冲突，若想使用，请先关闭双WAN功能');
const target=el('DIV',asyncWarning);body.appendChild(target);
notify([{target}]);
assert.equal(asyncWarning.nodeValue,warning.nodeValue);
console.log('OK '+process.argv[1]);
'''
        snippet=(ROOT/'resources/dynamic_messages_v85.txt').read_text(encoding='utf-8')
        js=snippet.split('<script type="text/javascript">',1)[1].split('</script>',1)[0]
        for lang in ('ru','en'):
            with self.subTest(lang=lang):
                result=subprocess.run(['node','-e',harness,lang], input=js.replace('<%=be65_v85_lang%>',lang),
                                      text=True,encoding='utf-8',capture_output=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn('OK '+lang,result.stdout)

if __name__=='__main__':unittest.main()
