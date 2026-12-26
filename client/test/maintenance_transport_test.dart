import 'package:cryptofile/vault.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

void main() {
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
