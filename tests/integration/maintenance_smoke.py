#!/usr/bin/env python3
"""Real stateless-worker drain drill. DISPOSABLE Kubernetes cluster and PostgreSQL only.

Requires KORDEX_BINARY, KORDEX_AGENT_BINARY, KORDEX_OPERATOR_BINARY,
KORDEX_KEYGEN_BINARY, KORDEX_TEST_DATABASE_URL, KUBECONFIG, KUBECTL and HELM.
The chart RBAC is exercised through Kubernetes service-account impersonation.
No package update, kernel update, host command or reboot is performed.
"""
import datetime
import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

root = Path(__file__).resolve().parents[2]
kubectl = os.environ['KUBECTL']
helm = os.environ['HELM']
base = 'http://127.0.0.1:58083'
admin = secrets.token_hex(32)
namespace = 'kordex-drill-'+secrets.token_hex(4)
workloads = namespace+'-apps'
processes = []
logs = []
projection_stop = threading.Event()
projection_thread = None

class APIError(RuntimeError):
    def __init__(self, method, path, status, problem):
        super().__init__(f'API {method} {path} failed: HTTP {status} ({problem})')
        self.status = status

def command(args, data=None):
    try:
        return subprocess.check_output(args, input=data, text=True, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as error:
        detail = 'configuration command failed' if '--raw' in args else error.output[-4000:]
        raise RuntimeError('test command failed: '+detail) from error

def k(*args, value=None):
    return command([kubectl, *args], None if value is None else json.dumps(value))

def apply(value):
    return k('apply', '-f', '-', value=value)

def call(method, path, value=None):
    request = urllib.request.Request(base+path, method=method,
        data=None if value is None else json.dumps(value).encode(),
        headers={'Authorization': 'Bearer '+admin, 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        # Keep diagnostics useful without dumping request bodies, bearer tokens,
        # or arbitrary server response text into CI logs.
        try:
            problem = json.load(error).get('error', 'unknown_problem')
        except (ValueError, AttributeError):
            problem = 'unreadable_problem'
        raise APIError(method, path, error.code, problem) from error

def wait_for(check, timeout=180):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        if any(p.poll() is not None for p in processes):
            raise RuntimeError('a test service exited unexpectedly')
        try:
            result = check()
            if result:
                return result
        except (urllib.error.URLError, ConnectionError):
            pass
        time.sleep(0.3)
    raise RuntimeError('timed out waiting for maintenance checkpoint')

def start(binary, env, name, directory):
    log = open(Path(directory)/(name+'.log'), 'w+')
    logs.append(log)
    process = subprocess.Popen([binary], env=env, stdout=log, stderr=log)
    processes.append(process)
    return process

def stop(process):
    if process in processes:
        processes.remove(process)
    if process.poll() is None:
        process.terminate()
        if process.wait(timeout=80) != 0:
            raise RuntimeError('service failed graceful shutdown')

def chart(chart_name, template, cluster, extra, extra_args=()):
    args = [helm, 'template', 'smoke', str(root/'deployments/helm'/chart_name),
            '--namespace', namespace, '--kube-version', '1.30.0', '--show-only', template,
            '--set', 'clusterID='+cluster]
    for item in extra:
        args += ['--set', item]
    args += list(extra_args)
    manifest = command(args)
    command([kubectl, 'apply', '-f', '-'], manifest)

def impersonation_config(path, service_account):
    config = json.loads(k('config', 'view', '--raw', '-o', 'json'))
    for user in config['users']:
        user['user']['as'] = 'system:serviceaccount:'+namespace+':'+service_account
    path.write_text(json.dumps(config))
    path.chmod(0o600)

def local_listener_address():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        return f'127.0.0.1:{listener.getsockname()[1]}'

def admission_listener_ready(ca_file, service_dns):
    try:
        with socket.create_connection(('127.0.0.1', 9443), timeout=1) as connection:
            context = ssl.create_default_context(cafile=str(ca_file))
            with context.wrap_socket(connection, server_hostname=service_dns):
                return True
    except (OSError, ssl.SSLError):
        return False

with tempfile.TemporaryDirectory(prefix='kordex-maintenance-') as directory:
    directory = Path(directory)
    try:
        # Set a default namespace in a private kubeconfig copy, without overriding explicit ledger namespaces.
        config = json.loads(k('config', 'view', '--raw', '-o', 'json'))
        for entry in config['contexts']:
            entry['context']['namespace'] = namespace
        admin_config = directory/'admin.kubeconfig'
        admin_config.write_text(json.dumps(config))
        admin_config.chmod(0o600)
        os.environ['KUBECONFIG'] = str(admin_config)
        private, public = directory/'signing-key', directory/'keys.json'
        command([os.environ['KORDEX_KEYGEN_BINARY'], '-private-file', str(private), '-public-file', str(public)])
        env = dict(os.environ, DATABASE_URL=os.environ['KORDEX_TEST_DATABASE_URL'],
            KORDEX_ADMIN_TOKEN=admin, KORDEX_LOCAL_DEVELOPMENT='true',
            KORDEX_LISTEN_ADDRESS='127.0.0.1:58083', KORDEX_OIDC_ISSUER='',
            KORDEX_OIDC_AUDIENCE='', KORDEX_MAINTENANCE_SIGNING_KEY_FILE=str(private))
        subprocess.run([os.environ['KORDEX_BINARY'], '-migrate'], env=env,
                       check=True, stdout=subprocess.DEVNULL)
        start(os.environ['KORDEX_BINARY'], env, 'control', directory)
        wait_for(lambda: call('GET', '/readyz'))
        k('apply', '-f', str(root/'operator/config/crd'))
        for kind in ['nodemaintenances', 'maintenancepolicies', 'maintenancecampaigns']:
            k('wait', '--for=condition=Established', 'crd/'+kind+'.operations.kordex.local', '--timeout=60s')
        for name in [namespace, workloads]:
            apply({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': name}})
        org = call('POST', '/v1/organizations', {'name': namespace})
        prefix = '/v1/organizations/'+org['id']
        site = call('POST', prefix+'/sites', {'name': 'lab', 'region': 'local'})
        fleet = call('POST', prefix+'/fleets', {'name': 'lab'})
        cluster = call('POST', prefix+'/clusters', {'name': 'kind', 'siteId': site['id'],
                         'fleetId': fleet['id'], 'provider': 'self-managed'})
        cluster_id = cluster['id']
        enrollment = call('POST', prefix+'/clusters/'+cluster_id+'/enrollment-tokens')
        token_file = directory/'enrollment'
        token_file.write_text(enrollment['token'])
        token_file.chmod(0o600)
        identity_file = directory/'identity.json'
        identity_file.write_bytes(b'')
        identity_file.chmod(0o600)
        identity_secret = 'smoke-agent-identity'

        # The real operator webhook runs as a host process in this smoke test.
        # Its Kubernetes Service points at the Docker bridge gateway, while the
        # API server still calls the production Service DNS name and verifies
        # the same serving certificate and admission handler used in-cluster.
        admission_dir = directory/'admission-tls'
        admission_dir.mkdir(mode=0o700)
        ca_file, cert_file, key_file = admission_dir/'ca.crt', admission_dir/'tls.crt', admission_dir/'tls.key'
        # This render uses Helm release name "smoke", so the packaged VWC and
        # Service both use smoke-operator-admission. Keep manual Endpoints on
        # that exact Service; the API server fails closed for any mismatch.
        admission_service = 'smoke-operator-admission'
        admission_dns = admission_service+'.'+namespace+'.svc'
        command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                 '-keyout', str(key_file), '-out', str(cert_file), '-subj', '/CN='+admission_dns,
                 '-addext', 'basicConstraints=critical,CA:TRUE',
                 '-addext', 'keyUsage=critical,digitalSignature,keyCertSign,cRLSign',
                 '-addext', 'extendedKeyUsage=serverAuth',
                 '-addext', 'subjectAltName=DNS:'+admission_dns])
        ca_file.write_bytes(cert_file.read_bytes())
        for path in [ca_file, cert_file, key_file]:
            path.chmod(0o600)
        operator_chart_args = ['--set-file', 'registrationRecoveryAdmission.caBundle='+str(ca_file)]
        for template in ['templates/ledger.yaml', 'templates/capabilities-lease.yaml',
                         'templates/connection-lease.yaml', 'templates/rbac.yaml']:
            chart('kordex-operator', template, cluster_id,
                  ['hubPublicKeysConfigMap=hub-trust'], operator_chart_args)
        for template in ['templates/identity.yaml', 'templates/rbac.yaml']:
            chart('kordex-agent', template, cluster_id, ['controlPlaneURL=https://hub.example',
                  'enrollmentSecretName=enrollment', 'maintenance.enabled=true'])

        agent_config, operator_config = directory/'agent.kubeconfig', directory/'operator.kubeconfig'
        impersonation_config(agent_config, 'smoke-agent')
        impersonation_config(operator_config, 'smoke-operator')
        agent_env = dict(os.environ, KUBECONFIG=str(agent_config), KORDEX_NAMESPACE=namespace,
            KORDEX_CONTROL_PLANE_URL=base, KORDEX_CLUSTER_ID=cluster_id,
            KORDEX_HEALTH_ADDR=local_listener_address(),
            KORDEX_LOCAL_DEVELOPMENT='true', KORDEX_STATE_FILE='',
            KORDEX_STATE_SECRET=identity_secret, KORDEX_LEASE_NAME='smoke-agent',
            KORDEX_STATE_SECRET_FILE=str(identity_file),
            KORDEX_ENROLLMENT_TOKEN_FILE=str(token_file), KORDEX_ENABLE_MAINTENANCE='true',
            POD_UID='smoke-agent-process')

        # The agent runs as a host process in this smoke test, so it has no
        # kubelet-managed projected Secret volume. Mirror only its named state
        # key to the temporary file to model kubelet's eventual projection
        # update after the agent patches the Secret. Never print the value.
        def refresh_identity_projection():
            while not projection_stop.is_set():
                result = subprocess.run(
                    [kubectl, '-n', namespace, 'get', 'secret', identity_secret, '-o', 'json'],
                    text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
                if result.returncode == 0:
                    try:
                        encoded = json.loads(result.stdout).get('data', {}).get('state.json', '')
                        if encoded:
                            content = base64.b64decode(encoded, validate=True)
                            next_file = identity_file.with_name('identity.next')
                            next_file.write_bytes(content)
                            next_file.chmod(0o400)
                            os.replace(next_file, identity_file)
                    except (ValueError, OSError, TypeError):
                        pass
                projection_stop.wait(0.5)

        projection_thread = threading.Thread(target=refresh_identity_projection, daemon=True)
        projection_thread.start()
        operator_env = dict(os.environ, KUBECONFIG=str(operator_config),
            KORDEX_NAMESPACE=namespace, KORDEX_CLUSTER_ID=cluster_id,
            KORDEX_HEALTH_PROBE_ADDR=local_listener_address(),
            KORDEX_HUB_PUBLIC_KEYS_FILE=str(public),
            KORDEX_ADMISSION_CERT_DIR=str(admission_dir),
            KORDEX_ADMISSION_SERVICE_NAME=admission_service,
            KORDEX_AGENT_SERVICE_ACCOUNT='smoke-agent',
            KORDEX_OPERATOR_SERVICE_ACCOUNT='smoke-operator')
        operator = start(os.environ['KORDEX_OPERATOR_BINARY'], operator_env, 'operator', directory)

        def initialized_connection_lease():
            lease = json.loads(k('get', 'lease', 'kordex-hub-connection', '-o', 'json'))
            annotations = lease.get('metadata', {}).get('annotations', {})
            return lease if lease.get('spec', {}).get('holderIdentity') == cluster_id and annotations.get('operations.kordex.local/cluster-uid') else None
        wait_for(initialized_connection_lease)
        wait_for(lambda: admission_listener_ready(ca_file, admission_dns))
        chart('kordex-operator', 'templates/registration-lease-admission.yaml', cluster_id,
              ['hubPublicKeysConfigMap=hub-trust'], operator_chart_args)
        k('patch', 'service', admission_service, '--type=merge', '-p', '{"spec":{"selector":null}}')
        network = json.loads(command(['docker', 'network', 'inspect', 'kind']))[0]
        gateway = network['IPAM']['Config'][0]['Gateway']
        def publish_admission_endpoint():
            apply({'apiVersion': 'v1', 'kind': 'Endpoints',
                   'metadata': {'name': admission_service, 'namespace': namespace},
                   'subsets': [{'addresses': [{'ip': gateway}],
                                'ports': [{'name': 'https', 'port': 9443, 'protocol': 'TCP'}]}]})
        publish_admission_endpoint()

        # Exercise the positive API-server admission path directly using an
        # authenticated Kubernetes impersonation of the agent ServiceAccount.
        # Keep kubectl's full AdmissionReview failure detail if the webhook
        # endpoint or handler rejects an otherwise valid same-holder renewal.
        agent_lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        agent_lease['spec']['renewTime'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        command([kubectl, '--kubeconfig', str(agent_config), '-n', namespace, 'replace', '-f', '-'],
                json.dumps(agent_lease))

        start(os.environ['KORDEX_AGENT_BINARY'], agent_env, 'agent', directory)
        inventory_path = prefix+'/clusters/'+cluster_id+'/nodes'
        def ready_workers():
            items = call('GET', inventory_path)['items']
            ready = [n for n in items if not n['controlPlane'] and n['ready']]
            return (items, ready) if len(ready) >= 2 else None
        nodes, workers = wait_for(ready_workers)
        forged_lease = json.loads(k('--kubeconfig', str(agent_config), '-n', namespace,
            'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        forged_lease['spec']['holderIdentity'] = '22222222-2222-4222-8222-222222222222'
        forged = subprocess.run([kubectl, '--kubeconfig', str(agent_config), '-n', namespace,
            'replace', '-f', '-'], input=json.dumps(forged_lease), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if forged.returncode == 0 or 'admission webhook' not in forged.stdout:
            raise RuntimeError('real API server did not reject agent holder mutation at admission')
        target = workers[0]
        k('label', 'node', target['name'], 'operations.kordex.local/maintenance=stateless', '--overwrite')
        apply({'apiVersion': 'operations.kordex.local/v1alpha1', 'kind': 'MaintenancePolicy',
            'metadata': {'name': 'safe-workers', 'namespace': namespace},
            'spec': {'allowedActions': ['ValidateOnly', 'DrainAndVerify'],
                     'nodeSelector': {'matchLabels': {'operations.kordex.local/maintenance': 'stateless'}},
                     'recoverySeconds': 10, 'gracePeriodSeconds': 30}})
        policy = json.loads(k('-n', namespace, 'get', 'maintenancepolicy', 'safe-workers', '-o', 'json'))
        policies_path = prefix+'/clusters/'+cluster_id+'/maintenance-policies'
        def policy_admission_ready():
            catalog = call('GET', policies_path)
            capabilities = catalog.get('operatorCapabilities') or {}
            entry = next((item for item in catalog.get('items', [])
                          if item.get('policy', {}).get('name') == policy['metadata']['name']), None)
            return (catalog if catalog.get('fresh') is True
                    and capabilities.get('nodeMaintenance') is True
                    and entry is not None
                    and entry.get('policy', {}).get('uid') == policy['metadata']['uid']
                    and entry.get('policy', {}).get('generation') == policy['metadata']['generation']
                    and not entry.get('suspended', True)
                    and {'ValidateOnly', 'DrainAndVerify'} <= set(entry.get('allowedActions', []))
                    else None)
        wait_for(policy_admission_ready)
        labels = {'app': namespace}
        apply({'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': 'web', 'namespace': workloads},
            'spec': {'replicas': 2, 'selector': {'matchLabels': labels}, 'template': {
                'metadata': {'labels': labels}, 'spec': {
                    'affinity': {'nodeAffinity': {'preferredDuringSchedulingIgnoredDuringExecution': [
                        {'weight': 100, 'preference': {'matchExpressions': [
                            {'key': 'kubernetes.io/hostname', 'operator': 'In', 'values': [target['name']]}]}}]}},
                    'containers': [{'name': 'web', 'image': 'registry.k8s.io/pause:3.10.1',
                                    'resources': {'requests': {'cpu': '10m', 'memory': '16Mi'}}}]}}}})
        k('-n', workloads, 'rollout', 'status', 'deployment/web', '--timeout=120s')
        original = json.loads(k('-n', workloads, 'get', 'pods', '-o', 'json'))['items']
        target_uids = {p['metadata']['uid'] for p in original if p['spec']['nodeName'] == target['name']}
        assert target_uids, 'fixture has no workload on the maintenance node'
        apply({'apiVersion': 'policy/v1', 'kind': 'PodDisruptionBudget',
            'metadata': {'namespace': workloads, 'name': 'web'},
            'spec': {'minAvailable': 2, 'selector': {'matchLabels': labels}}})
        request = {'operationId': str(uuid.uuid4()), 'nodeName': target['name'],
                   'nodeUid': target['uid'], 'action': 'DrainAndVerify',
                   'policy': {'name': policy['metadata']['name'], 'uid': policy['metadata']['uid'],
                              'generation': policy['metadata']['generation']}}
        operations_path = prefix+'/clusters/'+cluster_id+'/operations'
        issued = call('POST', operations_path, request)
        name = 'op-'+request['operationId']
        def observed():
            return next((op for op in call('GET', operations_path)['items'] if op['id']==request['operationId']), None)
        blocked = wait_for(lambda: (op if (op := observed()) and op['phase']=='Blocked' else None))
        assert blocked['status']['reason'] == 'PDBBlocked', blocked['status']
        node = json.loads(k('get', 'node', target['name'], '-o', 'json'))
        assert not node['spec'].get('unschedulable', False), 'PDB-blocked operation cordoned the node'
        k('-n', workloads, 'patch', 'pdb', 'web', '--type=merge', '-p', '{"spec":{"minAvailable":1}}')
        wait_for(lambda: json.loads(k('get', 'node', target['name'], '-o', 'json'))['spec'].get('unschedulable', False))
        k('delete', 'endpoints', admission_service, '--ignore-not-found=true')
        stop(operator)
        operator = start(os.environ['KORDEX_OPERATOR_BINARY'], operator_env, 'operator-restarted', directory)
        wait_for(lambda: admission_listener_ready(ca_file, admission_dns))
        publish_admission_endpoint()
        completed = wait_for(lambda: (op if (op := observed()) and op['phase']=='Succeeded' else None))
        k('-n', workloads, 'rollout', 'status', 'deployment/web', '--timeout=60s')
        node = json.loads(k('get', 'node', target['name'], '-o', 'json'))
        assert not node['spec'].get('unschedulable', False)
        assert 'operations.kordex.local/cordon-owner' not in node['metadata'].get('annotations', {})
        remaining = json.loads(k('-n', workloads, 'get', 'pods', '-o', 'json'))['items']
        assert not target_uids.intersection(p['metadata']['uid'] for p in remaining), 'workload was not evicted'
        events = completed['status']['events']
        assert completed['sequence'] == len(events)
        assert {'Cordoning', 'Draining', 'VerifyingNode', 'VerifyingWorkloads', 'Uncordoning', 'Succeeded'} <= {e['phase'] for e in events}
        again = call('POST', operations_path, request)
        assert again['phase']=='Succeeded' and again['command']==issued['command'], 'retry reissued an operation'
        # Phase 4: real outbound agent target operations (one cluster),
        # durable staged progress, paused admission, two schedulers and signed cancellation.
        for worker in workers:
            k('label', 'node', worker['name'], 'operations.kordex.local/maintenance=stateless', '--overwrite')
        wait_for(lambda: len([n for n in call('GET', inventory_path)['items']
                  if n.get('labels', {}).get('operations.kordex.local/maintenance')=='stateless']) == len(workers))
        now = datetime.datetime.now(datetime.timezone.utc)
        campaign_spec = {'name': 'kind-validate-campaign', 'action': 'ValidateOnly',
            'approvalMode': 'None', 'selection': {'clusterIds': [cluster_id],
                 'nodeSelector': 'operations.kordex.local/maintenance=stateless'},
            'policies': [{'clusterId': cluster_id, 'policy': request['policy']}],
            'windows': [{'start': (now-datetime.timedelta(minutes=1)).isoformat(),
                         'end': (now+datetime.timedelta(hours=1)).isoformat(), 'timeZone': 'UTC'}]}
        campaigns_path = prefix+'/campaigns'
        campaign = call('POST', campaigns_path, {'id': str(uuid.uuid4()), 'spec': campaign_spec})
        campaign_path = campaigns_path+'/'+campaign['id']
        campaign = call('POST', campaign_path+'/start', {'revision': campaign['revision']})
        campaign = call('POST', campaign_path+'/pause', {'revision': campaign['revision']})
        scheduler_env = dict(env, KORDEX_SCHEDULER_HEALTH_ADDR=local_listener_address(),
            KORDEX_SCHEDULER_METRICS_ADDR=local_listener_address())
        scheduler2_env = dict(env, KORDEX_SCHEDULER_HEALTH_ADDR=local_listener_address(),
            KORDEX_SCHEDULER_METRICS_ADDR=local_listener_address())
        scheduler = start(os.environ['KORDEX_SCHEDULER_BINARY'], scheduler_env, 'scheduler', directory)
        scheduler2 = start(os.environ['KORDEX_SCHEDULER_BINARY'], scheduler2_env, 'scheduler-2', directory)
        time.sleep(1)
        assert call('GET', campaign_path)['phase']=='Paused'
        assert all(t['attempts']==0 for t in call('GET', campaign_path+'/targets')['items'])
        campaign = call('POST', campaign_path+'/resume', {'revision': campaign['revision']})
        wait_for(lambda: any(t['attempts']>0 for t in call('GET', campaign_path+'/targets')['items']))
        stop(scheduler)  # Remaining replica must complete the persisted campaign.
        finished_campaign = wait_for(lambda: (c if (c := call('GET', campaign_path))['phase']=='Succeeded' else None))
        assert finished_campaign['progress']['succeeded']==len(workers), finished_campaign
        assert any(e['kind']=='stage_advanced' for e in call('GET', campaign_path+'/events')['items'])
        k('delete', 'endpoints', admission_service, '--ignore-not-found=true')
        stop(operator)
        campaign_spec['name']='kind-cancel-campaign'
        campaign = call('POST', campaigns_path, {'id': str(uuid.uuid4()), 'spec': campaign_spec})
        cancel_path = campaigns_path+'/'+campaign['id']
        campaign = call('POST', cancel_path+'/start', {'revision': campaign['revision']})
        def offered_cancel_operation():
            return next((op for op in call('GET', operations_path)['items']
                         if op.get('campaignId')==campaign['id'] and op['deliveredAt']), None)
        offered = wait_for(offered_cancel_operation)
        def request_cancel():
            current = call('GET', cancel_path)
            try:
                return call('POST', cancel_path+'/cancel', {'revision': current['revision']})
            except APIError as error:
                if error.status==409:
                    return None
                raise
        cancelled = wait_for(request_cancel)
        assert cancelled['phase']=='Cancelling', 'offered work was released without local acknowledgment'
        wait_for(lambda: json.loads(k('-n', namespace, 'get', 'nodemaintenance', 'op-'+offered['id'], '-o', 'json'))['metadata'].get('annotations', {}).get('operations.kordex.local/cancellation'))
        operator = start(os.environ['KORDEX_OPERATOR_BINARY'], operator_env, 'operator-cancel-recovery', directory)
        wait_for(lambda: admission_listener_ready(ca_file, admission_dns))
        publish_admission_endpoint()
        wait_for(lambda: call('GET', cancel_path)['phase']=='Cancelled')
        cancelled_operation = next(op for op in call('GET', operations_path)['items'] if op['id']==offered['id'])
        assert cancelled_operation['phase']=='Cancelled'
        assert all(not json.loads(k('get', 'node', n['name'], '-o', 'json'))['spec'].get('unschedulable', False) for n in workers)
        print('Campaign smoke passed: staged targets, pause/resume, two schedulers, worker shutdown, signed withdrawal, operator restart, verified cancellation.')
        original_cr = json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))
        wait_for(lambda: not json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))['metadata'].get('finalizers'))
        k('-n', namespace, 'delete', 'nodemaintenance', name, '--wait=true')
        apply({'apiVersion': 'operations.kordex.local/v1alpha1', 'kind': 'NodeMaintenance',
               'metadata': {'name': name, 'namespace': namespace}, 'spec': original_cr['spec']})
        rejected = wait_for(lambda: (m if (m := json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))).get('status', {}).get('reason')=='DuplicateOperation' else None))
        assert rejected['status']['phase']=='Failed'
        print('Maintenance smoke passed: real chart RBAC, PDB block, signed delivery, eviction, operator restart, workload recovery, uncordon, durable replay rejection.')
    except Exception:
        for log in logs:
            log.flush()
            log.seek(0)
            print('\n'.join(log.read().splitlines()[-12:]))
        raise
    finally:
        projection_stop.set()
        if projection_thread is not None:
            projection_thread.join(timeout=2)
        for process in list(reversed(processes)):
            stop(process)
        for log in logs:
            log.close()
