import 'package:cryptofile/vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

void main() {
  test(
    'owner setup pins both IDs and recurring sync uses only its session',
    () async {
      final requests = <Map<String, Object>>[];
      final handle = 'ac' * 32, header = 'ab' * 32, head = 'de' * 32;
      final vault = Vault(p.absolute('vault'), (_, request) async {
        requests.add(request);
        return {'ok': true, 'replica': handle, 'status': 'conflict'};
      });
      await vault.enrollCopy(header, head);
      final session = await vault.startReplica('backup', header);
      expect((await vault.replicaTick(session))['status'], 'conflict');
      await vault.startReplica('primary', header, reviewed: head);
      expect(requests, [
        {
          'op': 'enroll-copy',
          'hardware': 'primary',
          'header': header,
          'snapshot': head,
        },
        {'op': 'start-replica', 'hardware': 'backup', 'header': header},
        {'op': 'replica-tick', 'session': handle},
        {
          'op': 'start-replica',
          'hardware': 'primary',
          'header': header,
          'snapshot': head,
        },
      ]);
    },
  );
  test('list sends maintenance options only when enabled', () async {
    final requests = <Map<String, Object>>[];
    final vault = Vault(p.absolute('vault'), (_, request) async {
      requests.add(request);
      return {'versions': [], 'maintenance': 'pending', 'pending': 7};
    });
    final key = 'ab' * 32;
    await vault.list(key);
    expect(requests.last, {'op': 'list', 'secret': key});
    await vault.list(key, autoScrub: true, autoUpload: true, headerPin: 'pin');
    expect(requests.last, {
      'op': 'list',
      'secret': key,
      'auto_scrub': true,
      'auto_upload': true,
      'header': 'pin',
    });
    expect(vault.maintenance, 'pending');
    expect(vault.maintenancePending, 7);
  });
}
