#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Stub of the build host for infra/ssm-run.sh: decides from the script text what to print (LP_* lines like infra/remote/*.sh)."""
import sys, os, re, json, hashlib, base64
W = os.environ['LP_WORLD']; script = open(sys.argv[2]).read()
open(W + '.ssm', 'a').write(script.replace('\n', ' ; ')[:300] + '\n')
st = json.load(open(W + '.bh')) if os.path.exists(W + '.bh') else {'boot': 1, 'fp': '', 'envsha': ''}
def save(): json.dump(st, open(W + '.bh', 'w'))
out = []
def p(s): out.append(s)
if os.environ.get('LP_SSM_FAIL') and os.environ['LP_SSM_FAIL'] in script:
    print('ssm-run: status Failed'); print('---- stdout'); print('LP_ERROR=injected'); sys.exit(1)
m = re.search(r'echo ([0-9a-f]{16}) > /opt/lp/remote/\.fp', script)
if 'cat /opt/lp/remote/.fp' in script: p(st['fp'] or 'none')
elif m: st['fp'] = m.group(1); p('LP_REMOTE_OK=1')
elif 'LP_ENV_OK' in script:
    m2 = re.search(r'FC_SHA256=(\w*)', script); st['envsha'] = m2.group(1) if m2 else ''; p('LP_ENV_OK=1')
elif 'ami.sh discover' in script: p('LP_KUBELET_VERSION=1.36.5'); p('LP_K8S_PATCH=1.36.5'); p('LP_BUNDLE_DATE=2026-11-06'); p('LP_BUNDLES_SEEN=3')
elif 'ami.sh fetch-fc' in script: p('LP_FC_SHA256=' + st['envsha']); p('LP_FC_FILE=/opt/lp/fc/x.tgz')
elif 'ami.sh build' in script: p('LP_STARTED=1')
elif '/opt/lp/build.done' in script: p('0'); p('install-pod-isolation.sh exit=0 seconds=32')
elif 'boot_id' in script: p('00000000-0000-0000-0000-%012d' % st['boot'])
elif 'ami.sh reboot' in script: st['boot'] += 1; p('LP_REBOOTING=1')
elif 'ami.sh verify' in script:
    p('LP_KERNEL=6.18.56-125.164.amzn2023.x86_64'); p('LP_FIRECRACKER=Firecracker v1.18.0'); p('LP_SHIM_VERSION=0.1.4274.0'); p('LP_SHIM_SHA256=' + 'ab' * 32)
    p('LP_EIF_SHA256=' + 'cd' * 32); p('LP_FC_BIN_SHA256=' + 'ef' * 32); p('LP_VERIFY_OK')
elif 'ami.sh clean' in script: p('LP_CLEAN_OK')
elif 'tools.sh docker-prepare' in script: p('LP_DOCKER=Docker version 25.0.14')
elif 'tools.sh image-build' in script:
    m3 = re.search(r'image-build \S+ (\S+) ', script); uri = m3.group(1); repo, tag = uri.split('/', 1)[1].split(':')
    dg = 'sha256:' + hashlib.sha256(uri.encode()).hexdigest(); w = json.load(open(W))
    w['repos'][repo]['images'][tag] = {'manifest': {}, 'digest': dg}; json.dump(w, open(W, 'w')); p('LP_IMAGE_DIGEST=' + dg)
elif 'tools.sh genpolicy-tools' in script: p('LP_SIGNATURE=verified'); p('LP_SIGNED_SHIM_SHA256=' + 'ab' * 32); p('LP_GENPOLICY_SHA256=' + '12' * 32); p('LP_GENPOLICY=installed')
elif 'tools.sh genpolicy-run' in script:
    m4 = re.search(r'genpolicy-run (\S+) (\S+) (\S+)', script); st['last'] = m4.group(3); st['man_' + m4.group(3)] = m4.group(1); p('LP_GP_RC=0')
elif 'tools.sh genpolicy-fetch' in script:
    name = re.search(r'genpolicy-fetch (\S+)', script).group(1)
    mf = open(W + '.ship/' + st['man_' + name].replace('/', '_')).read(); pod = json.loads(mf); image = pod['spec']['containers'][0]['image']
    pcr = hashlib.sha384(mf.encode()).hexdigest()
    adm = 'permit(\n  principal,\n  action == Agent::Action::"CreateContainer",\n  resource\n) when {\n  context.image_ref == "%s"\n};\n' % image
    env = json.dumps({'version': 1, 'admission_policy': adm, 'runtime_policy': 'permit(principal, action, resource);\n'})
    p('LP_POLICY_B64_BEGIN'); p(base64.b64encode(env.encode()).decode()); p('LP_POLICY_B64_END')
    p('LP_GP_LOG_BEGIN'); p('--- Predicted PCR17 ---'); p(pcr); p('--- KMS condition ---'); p('LP_GP_LOG_END')
else: p('stub: unknown script: ' + script[:100])
save()
print('ssm-run: status Success'); print('---- stdout (last 200 lines)'); print('\n'.join(out))
