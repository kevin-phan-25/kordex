#!/usr/bin/env python3
"""Real stateless-worker drain drill. DISPOSABLE Kubernetes cluster and PostgreSQL only.

Requires KORDEX_BINARY, KORDEX_AGENT_BINARY, KORDEX_KEYGEN_BINARY,
KORDEX_TEST_DATABASE_URL, KUBECONFIG, KUBECTL and HELM.
The agent uses a short-lived API-issued ServiceAccount token, and the operator
admission webhook runs in its packaged container behind the chart Service.
No package update, kernel update, host command or reboot is performed.
"""
import datetime
import base64
import json
import os
from pathlib import Path
import secrets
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

def service_account_config(path, service_account):
    config = json.loads(k('config', 'view', '--raw', '-o', 'json'))
    token = k('-n', namespace, 'create', 'token', service_account, '--duration=30m').strip()
    if not token:
        raise RuntimeError('Kubernetes API did not issue a ServiceAccount token')
    for user in config['users']:
        user['user'] = {'token': token}
    path.write_text(json.dumps(config))
    path.chmod(0o600)

def local_listener_address():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        return f'127.0.0.1:{listener.getsockname()[1]}'

def admission_service_ready():
    result = subprocess.run([kubectl, '-n', namespace, 'get', 'endpointslices.discovery.k8s.io',
        '-l', 'kubernetes.io/service-name=smoke-operator-admission', '-o', 'json'],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode != 0:
        raise RuntimeError('could not query admission EndpointSlices: '+result.stderr[-1000:])
    # A just-published Service can briefly have no EndpointSlice addresses.
    # Empty results remain not-ready and are retried by wait_for.
    if not result.stdout.strip():
        return False
    try:
        slices = json.loads(result.stdout).get('items', [])
    except json.JSONDecodeError as error:
        raise RuntimeError('kubectl returned invalid admission EndpointSlice JSON') from error
    for endpoint_slice in slices:
        if not any(port.get('port') == 9443 and port.get('protocol', 'TCP') == 'TCP'
                   for port in endpoint_slice.get('ports', [])):
            continue
        if any(endpoint.get('addresses') and (endpoint.get('conditions') or {}).get('ready') is not False
               for endpoint in endpoint_slice.get('endpoints', [])):
            return True
    return False

def stop_operator():
    k('-n', namespace, 'scale', 'deployment/smoke-operator', '--replicas=0')
    wait_for(lambda: not admission_service_ready())
    # The API-server webhook is fail-closed even when the serving Pod is down.
    # Refresh the Lease object each attempt so a concurrent legitimate agent
    # renewal is reported as a conflict and does not mask the outage result.
    for _ in range(5):
        lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        lease['spec']['renewTime'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        result = subprocess.run([kubectl, '--kubeconfig', str(agent_config), '-n', namespace,
            'replace', '-f', '-'], input=json.dumps(lease), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if result.returncode == 0:
            raise RuntimeError('agent renewed the connection Lease while fail-closed admission was unavailable')
        if 'failed calling webhook' in result.stdout.lower():
            break
        if 'conflict' not in result.stdout.lower():
            raise RuntimeError('unexpected Lease renewal failure while admission was unavailable: '+result.stdout[-1000:])
    else:
        raise RuntimeError('could not observe fail-closed Lease admission after concurrent update conflicts')

def start_operator():
    k('-n', namespace, 'scale', 'deployment/smoke-operator', '--replicas=1')
    k('-n', namespace, 'rollout', 'status', 'deployment/smoke-operator', '--timeout=120s')
    wait_for(admission_service_ready)

def print_operator_diagnostics():
    selector = 'app.kubernetes.io/name=kordex-operator,app.kubernetes.io/instance=smoke'
    for args in [
        ['get', 'pods', '-l', selector, '-o', 'wide'],
        ['describe', 'pods', '-l', selector],
        ['get', 'events', '--sort-by=.lastTimestamp'],
        ['logs', '-l', selector, '--all-containers=true', '--tail=100', '--prefix'],
    ]:
        result = subprocess.run([kubectl, '-n', namespace, *args], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        print('\n$ kubectl -n '+namespace+' '+' '.join(args)+'\n'+result.stdout[-12000:])
    try:
        pods = json.loads(k('-n', namespace, 'get', 'pods', '-l', selector, '-o', 'json')).get('items', [])
        if not pods:
            return
        forward = subprocess.Popen([kubectl, '-n', namespace, 'port-forward',
            'pod/'+pods[0]['metadata']['name'], '18081:8081'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(30):
                if forward.poll() is not None:
                    break
                try:
                    with urllib.request.urlopen('http://127.0.0.1:18081/readyz?verbose', timeout=1) as response:
                        body = response.read().decode(errors='replace')
                except urllib.error.HTTPError as error:
                    body = error.read().decode(errors='replace')
                except (urllib.error.URLError, TimeoutError, OSError):
                    time.sleep(0.2)
                    continue
                print('\nOperator /readyz?verbose response:\n'+body[-12000:])
                for check in ['registration-lease-admission', 'registration-lease-webhook']:
                    try:
                        with urllib.request.urlopen('http://127.0.0.1:18081/readyz/'+check, timeout=2) as response:
                            detail = response.read().decode(errors='replace')
                    except urllib.error.HTTPError as error:
                        detail = error.read().decode(errors='replace')
                    print('\nOperator /readyz/'+check+' response:\n'+detail[-4000:])
                break
        finally:
            forward.terminate()
            try:
                forward.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forward.kill()
                forward.wait(timeout=5)
    except (KeyError, ValueError, RuntimeError, OSError) as error:
        print('Could not collect verbose operator readiness: '+str(error))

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
        # The operator uses a distinct local key to sign the Lease-transfer
        # receipt after its API-server CAS. Keep the test key isolated from the
        # hub maintenance authorization key and never print or persist it.
        recovery_signer_key = directory/'registration-recovery-signing-key.pem'
        command(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(recovery_signer_key)])
        recovery_signer_key.chmod(0o600)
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

        # The operator webhook runs in its packaged image as an in-cluster Pod.
        # The API server therefore reaches it through the actual ClusterIP
        # Service and Endpoints path used by supported installations.
        admission_dir = directory/'admission-tls'
        admission_dir.mkdir(mode=0o700)
        ca_file, cert_file, key_file = admission_dir/'ca.crt', admission_dir/'tls.crt', admission_dir/'tls.key'
        # This render uses Helm release name "smoke", so the packaged VWC and
        # Service both use smoke-operator-admission.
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
                         'templates/rbac.yaml']:
            chart('kordex-operator', template, cluster_id,
                  ['hubPublicKeysConfigMap=hub-trust'], operator_chart_args)
        # The agent chart alone creates and retains the initially unowned
        # connection Lease. The operator later initializes it under admission.
        for template in ['templates/identity.yaml', 'templates/rbac.yaml']:
            chart('kordex-agent', template, cluster_id, ['controlPlaneURL=https://hub.example',
                  'enrollmentSecretName=enrollment', 'maintenance.enabled=false'])

        agent_config = directory/'agent.kubeconfig'
        service_account_config(agent_config, 'smoke-agent')

        def agent_can(action, resource, resource_name=None):
            resource_kind, separator, api_group = resource.partition('.')
            attributes = {'namespace': namespace, 'verb': action, 'resource': resource_kind}
            if separator:
                attributes['group'] = api_group
            if resource_name:
                attributes['name'] = resource_name
            review = {'apiVersion': 'authorization.k8s.io/v1',
                      'kind': 'SelfSubjectAccessReview',
                      'spec': {'resourceAttributes': attributes}}
            args = [kubectl, '--kubeconfig', str(agent_config), 'create',
                    '--raw=/apis/authorization.k8s.io/v1/selfsubjectaccessreviews', '-f', '-']
            result = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, input=json.dumps(review), check=False)
            if result.returncode != 0:
                raise RuntimeError('agent authorization query failed: '+result.stdout[-1000:])
            try:
                response = json.loads(result.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError('agent authorization query returned invalid JSON: '+result.stdout[-1000:]) from error
            return response.get('status', {}).get('allowed') is True

        for action in ('get', 'list', 'create'):
            if not agent_can(action, 'registrationrecoveries.operations.kordex.local'):
                raise RuntimeError('maintenance-disabled agent lacks '+action+' on local recovery records')
        for action in ('update', 'patch', 'delete'):
            if agent_can(action, 'registrationrecoveries.operations.kordex.local'):
                raise RuntimeError('agent unexpectedly has '+action+' on registration recovery records')
        for action in ('get', 'list'):
            if not agent_can(action, 'nodemaintenances.operations.kordex.local'):
                raise RuntimeError('maintenance-disabled agent lacks '+action+' on durable operation records')
        if agent_can('create', 'nodemaintenances.operations.kordex.local'):
            raise RuntimeError('maintenance-disabled agent unexpectedly has NodeMaintenance creation permission')

        # Recovery and same-holder connection Lease renewal must remain available
        # while disruptive operation permissions are disabled.
        if (not agent_can('get', 'leases.coordination.k8s.io', 'kordex-hub-connection')
                or not agent_can('update', 'leases.coordination.k8s.io', 'kordex-hub-connection')):
            raise RuntimeError('maintenance-disabled agent cannot access its renewal Lease permissions')

        chart('kordex-agent', 'templates/rbac.yaml', cluster_id,
              ['controlPlaneURL=https://hub.example', 'enrollmentSecretName=enrollment',
               'maintenance.enabled=true'])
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
        def initialized_connection_lease():
            lease = json.loads(k('get', 'lease', 'kordex-hub-connection', '-o', 'json'))
            annotations = lease.get('metadata', {}).get('annotations', {})
            return lease if lease.get('spec', {}).get('holderIdentity') == cluster_id and annotations.get('operations.kordex.local/cluster-uid') else None
        k('create', 'configmap', 'hub-trust', '-n', namespace, '--from-file=keys.json='+str(public))
        k('create', 'secret', 'generic', 'kordex-operator-admission', '-n', namespace,
          '--from-file=ca.crt='+str(ca_file), '--from-file=tls.crt='+str(cert_file),
          '--from-file=tls.key='+str(key_file))
        k('create', 'secret', 'generic', 'kordex-registration-recovery-signer', '-n', namespace,
          '--from-file=private.pem='+str(recovery_signer_key))
        apply({'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': admission_service, 'namespace': namespace},
               'spec': {'type': 'ClusterIP', 'selector': {'app.kubernetes.io/name': 'kordex-operator',
                    'app.kubernetes.io/instance': 'smoke'},
                    'ports': [{'name': 'https', 'port': 443, 'targetPort': 'admission', 'protocol': 'TCP'}]}})
        chart_args = operator_chart_args + ['--set', 'registrationRecoveryAdmission.agentServiceAccount=smoke-agent',
            '--set', 'image.repository=kordex/operator', '--set', 'image.tag=ci',
            '--set', 'image.pullPolicy=IfNotPresent']
        chart('kordex-operator', 'templates/deployment.yaml', cluster_id,
              ['hubPublicKeysConfigMap=hub-trust'], chart_args)
        # Install the operator once before the webhook configuration so it can
        # initialize the agent-chart-provisioned empty Lease. Its readyz stays false
        # without admission, and maintenance remains disabled during bootstrap.
        wait_for(initialized_connection_lease)
        chart('kordex-operator', 'templates/registration-lease-admission.yaml', cluster_id,
              ['hubPublicKeysConfigMap=hub-trust'], operator_chart_args)
        k('-n', namespace, 'rollout', 'status', 'deployment/smoke-operator', '--timeout=120s')
        wait_for(admission_service_ready)

        # Capture the operator-initialized holder. The real agent process below
        # uses this ServiceAccount token and its normal client-go Update path
        # to prove that same-holder renewal passes API-server admission.
        lease_before_agent = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        forged_operator = subprocess.run([kubectl, '--kubeconfig', str(agent_config),
            '--as=system:serviceaccount:'+namespace+':smoke-operator', '-n', namespace,
            'get', 'lease', 'kordex-hub-connection'], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if forged_operator.returncode == 0 or 'impersonat' not in forged_operator.stdout.lower():
            raise RuntimeError('agent credentials unexpectedly impersonated the operator ServiceAccount')

        start(os.environ['KORDEX_AGENT_BINARY'], agent_env, 'agent', directory)
        inventory_path = prefix+'/clusters/'+cluster_id+'/nodes'
        def ready_workers():
            items = call('GET', inventory_path)['items']
            ready = [n for n in items if not n['controlPlane'] and n['ready']]
            return (items, ready) if len(ready) >= 2 else None
        nodes, workers = wait_for(ready_workers)
        management_pods = json.loads(k('-n', namespace, 'get', 'pods', '-o', 'json'))['items']
        active_management_nodes = {
            pod.get('spec', {}).get('nodeName') for pod in management_pods
            if pod.get('spec', {}).get('nodeName')
            and pod.get('status', {}).get('phase') not in ('Succeeded', 'Failed')
            and not pod.get('metadata', {}).get('deletionTimestamp')
        }
        pdb_targets = [worker for worker in workers if worker['name'] not in active_management_nodes]
        if not pdb_targets:
            raise RuntimeError('PDB fixture has no worker outside active management workload placement')
        target = pdb_targets[0]
        management_targets = [worker for worker in workers if worker['name'] != target['name']]
        if not management_targets:
            raise RuntimeError('management workload protection fixture requires a second worker')
        management_target = next(
            (worker for worker in management_targets if worker['name'] in active_management_nodes),
            management_targets[0],
        )
        before_renewal = datetime.datetime.fromisoformat(
            lease_before_agent['spec']['renewTime'].replace('Z', '+00:00'))
        def agent_renewed_connection_lease():
            current = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
            spec = current.get('spec', {})
            if spec.get('holderIdentity') != cluster_id or not spec.get('renewTime'):
                return None
            renewal = datetime.datetime.fromisoformat(spec['renewTime'].replace('Z', '+00:00'))
            return current if renewal > before_renewal else None
        wait_for(agent_renewed_connection_lease)
        forged_lease = json.loads(k('--kubeconfig', str(agent_config), '-n', namespace,
            'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        forged_lease['spec']['holderIdentity'] = '22222222-2222-4222-8222-222222222222'
        forged = subprocess.run([kubectl, '--kubeconfig', str(agent_config), '-n', namespace,
            'replace', '-f', '-'], input=json.dumps(forged_lease), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if forged.returncode == 0 or 'admission webhook' not in forged.stdout:
            raise RuntimeError('real API server did not reject agent holder mutation at admission')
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

        operations_path = prefix+'/clusters/'+cluster_id+'/operations'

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
        pdb = wait_for(lambda: (budget if (budget := json.loads(k('-n', workloads, 'get', 'pdb', 'web', '-o', 'json')))
            .get('status', {}).get('currentHealthy') == 2
            and budget['status'].get('desiredHealthy') == 2
            and budget['status'].get('disruptionsAllowed') == 0 else None))
        assert pdb['status']['disruptionsAllowed'] == 0
        management_now = json.loads(k('-n', namespace, 'get', 'pods', '-o', 'json'))['items']
        assert not any(pod.get('spec', {}).get('nodeName') == target['name']
                       and pod.get('status', {}).get('phase') not in ('Succeeded', 'Failed')
                       and not pod.get('metadata', {}).get('deletionTimestamp')
                       for pod in management_now), 'PDB target has a protected management workload'
        request = {'operationId': str(uuid.uuid4()), 'nodeName': target['name'],
                   'nodeUid': target['uid'], 'action': 'DrainAndVerify',
                   'policy': {'name': policy['metadata']['name'], 'uid': policy['metadata']['uid'],
                              'generation': policy['metadata']['generation']}}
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
        stop_operator()
        start_operator()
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
        management_pods = json.loads(k('-n', namespace, 'get', 'pods', '-o', 'json'))['items']
        management_nodes = {pod.get('spec', {}).get('nodeName') for pod in management_pods
            if pod.get('spec', {}).get('nodeName')
            and pod.get('status', {}).get('phase') not in ('Succeeded', 'Failed')
            and not pod.get('metadata', {}).get('deletionTimestamp')}
        campaign_workers = [worker for worker in workers if worker['name'] not in management_nodes]
        if not campaign_workers:
            raise RuntimeError('campaign fixture has no worker outside management workload placement')
        for worker in campaign_workers:
            k('label', 'node', worker['name'], 'operations.kordex.local/maintenance=stateless', '--overwrite')
        wait_for(lambda: len([n for n in call('GET', inventory_path)['items']
                  if n.get('labels', {}).get('operations.kordex.local/maintenance')=='stateless']) == len(campaign_workers))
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
        assert finished_campaign['progress']['succeeded']==len(campaign_workers), finished_campaign
        if len(campaign_workers) >= 3:
            assert any(e['kind']=='stage_advanced' for e in call('GET', campaign_path+'/events')['items'])
        stop_operator()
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
        start_operator()
        wait_for(lambda: call('GET', cancel_path)['phase']=='Cancelled')
        cancelled_operation = next(op for op in call('GET', operations_path)['items'] if op['id']==offered['id'])
        assert cancelled_operation['phase']=='Cancelled'
        assert all(not json.loads(k('get', 'node', n['name'], '-o', 'json'))['spec'].get('unschedulable', False) for n in workers)
        print('Campaign smoke passed: target execution, pause/resume, two schedulers, worker shutdown, signed withdrawal, operator Pod restart, verified cancellation.')
        original_cr = json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))
        wait_for(lambda: not json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))['metadata'].get('finalizers'))
        k('-n', namespace, 'delete', 'nodemaintenance', name, '--wait=true')
        apply({'apiVersion': 'operations.kordex.local/v1alpha1', 'kind': 'NodeMaintenance',
               'metadata': {'name': name, 'namespace': namespace}, 'spec': original_cr['spec']})
        rejected = wait_for(lambda: (m if (m := json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))).get('status', {}).get('reason')=='DuplicateOperation' else None))
        assert rejected['status']['phase']=='Failed'
        # Keep the independent management-workload case last. Its durable
        # operation stays bound to the safe-workers policy until cluster teardown,
        # so policy/label cleanup cannot invalidate the blocked operation or
        # interfere with the PDB and campaign cases above.
        k('label', 'node', management_target['name'],
          'operations.kordex.local/maintenance=stateless', '--overwrite')
        wait_for(lambda: next((node for node in call('GET', inventory_path)['items']
            if node.get('name') == management_target['name']
            and node.get('labels', {}).get('operations.kordex.local/maintenance') == 'stateless'), None))
        management_pod = {
            'apiVersion': 'v1', 'kind': 'Pod',
            'metadata': {'name': 'management-protection-probe', 'namespace': namespace},
            'spec': {'nodeName': management_target['name'], 'automountServiceAccountToken': False,
                     'containers': [{'name': 'probe', 'image': 'registry.k8s.io/pause:3.10.1',
                                     'resources': {'requests': {'cpu': '1m', 'memory': '4Mi'}}}]},
        }
        apply(management_pod)
        wait_for(lambda: (pod if (pod := json.loads(k('-n', namespace, 'get', 'pod',
            'management-protection-probe', '-o', 'json'))).get('status', {}).get('phase') == 'Running' else None))
        management_request = {'operationId': str(uuid.uuid4()), 'nodeName': management_target['name'],
                              'nodeUid': management_target['uid'], 'action': 'DrainAndVerify',
                              'policy': {'name': policy['metadata']['name'], 'uid': policy['metadata']['uid'],
                                         'generation': policy['metadata']['generation']}}
        call('POST', operations_path, management_request)
        def observed_management_block():
            return next((op for op in call('GET', operations_path)['items']
                         if op['id'] == management_request['operationId']), None)
        management_block = wait_for(lambda: (op if (op := observed_management_block())
            and op['phase'] == 'Blocked' else None))
        assert management_block['status']['reason'] == 'ManagementWorkloadOnTarget', management_block['status']
        guarded_node = json.loads(k('get', 'node', management_target['name'], '-o', 'json'))
        assert not guarded_node['spec'].get('unschedulable', False), 'management-workload block cordoned the node'
        k('-n', namespace, 'delete', 'pod', 'management-protection-probe', '--wait=true')
        print('Maintenance smoke passed: real chart RBAC, API-server Lease admission, PDB block, signed delivery, eviction, operator Pod restart, workload recovery, uncordon, durable replay rejection.')
    except Exception:
        for log in logs:
            log.flush()
            log.seek(0)
            print('\n'.join(log.read().splitlines()[-12:]))
        print_operator_diagnostics()
        raise
    finally:
        projection_stop.set()
        if projection_thread is not None:
            projection_thread.join(timeout=2)
        for process in list(reversed(processes)):
            stop(process)
        for log in logs:
            log.close()
