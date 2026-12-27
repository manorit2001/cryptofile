import 'package:cryptofile/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

void main() {
  testWidgets('NFC enrollment uses backup key drill outside the live vault', (
    tester,
  ) async {
    final calls = <Map<String, Object>>[];
    final root = p.absolute('private', 'vault');
    await tester.pumpWidget(
      VaultApp(
        root: root,
        runtimeConfig: true,
        transport: (_, request) async {
          calls.add(Map.of(request));
          return {
            'ok': true,
            'google_configured': false,
            'drive_available': false,
            'hardware_available': true,
            'enrollment_available': true,
            'session': 'de' * 32,
            'versions': [],
            'needsDrill': true,
          };
        },
      ),
    );
    await tester.pumpAndSettle();
    Future<void> tap(String text) async {
      final button = find.text(text);
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pumpAndSettle();
    }

    await tap('New vault');
    await tap('Set up two keys now');
    expect(find.textContaining('two different NFC'), findsOneWidget);
    await tap('Create with two security keys');
    expect(calls.last['hardware'], 'hardware-only');
    await tap('Unlock with primary key');
    await tap('Create local drill copy');
    expect(calls.last['hardware'], 'primary');
    expect(calls.last['path'], p.absolute('private', 'backup-key-drill'));
    await tap('Verify with backup key');
    expect(calls.last['op'], 'drill');
    expect(calls.last['hardware'], 'backup');
    expect(calls.last['path'], p.absolute('private', 'backup-key-drill'));
  });
}
