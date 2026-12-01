import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';
import 'package:path_provider/path_provider.dart';

void main() => runApp(const IndiavaultApp());

class IndiavaultApp extends StatelessWidget {
  const IndiavaultApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'Indiavault',
        debugShowCheckedModeBanner: false,
        theme: ThemeData(
          colorScheme: ColorScheme.fromSeed(
            seedColor: const Color(0xFF3757C8),
            brightness: Brightness.dark,
          ),
          useMaterial3: true,
        ),
        home: const VaultHome(),
      );
}

class VaultHome extends StatefulWidget {
  const VaultHome({super.key});

  @override
  State<VaultHome> createState() => _VaultHomeState();
}

class _VaultHomeState extends State<VaultHome> {
  static const _saltKey = 'indiavault.salt.v1';
  static const _masterKeyKey = 'indiavault.master_key.v1';
  static const _biometricKey = 'indiavault.biometric_enabled.v1';
  static const _aad = <int>[73, 110, 100, 105, 97, 86, 97, 117, 108, 116, 49];

  final _storage = const FlutterSecureStorage();
  final _auth = LocalAuthentication();
  final _passphraseController = TextEditingController();
  final _confirmController = TextEditingController();
  final _random = Random.secure();
  final _cipher = AesGcm.with256bits();

  SecretKey? _vaultKey;
  List<VaultItem> _items = [];
  bool _isSetup = false;
  bool _isLoading = true;
  bool _busy = false;
  bool _biometricEnabled = false;
  String? _startupError;

  @override
  void initState() {
    super.initState();
    _initialize();
  }

  @override
  void dispose() {
    _passphraseController.dispose();
    _confirmController.dispose();
    super.dispose();
  }

  Future<void> _initialize() async {
    try {
      final salt = await _storage.read(key: _saltKey);
      final savedKey = await _storage.read(key: _masterKeyKey);
      _biometricEnabled =
          (await _storage.read(key: _biometricKey)) == 'true';
      if (salt == null && savedKey == null) {
        _isSetup = true;
      } else if (salt == null || savedKey == null) {
        _startupError =
            'Vault credentials are incomplete. To avoid data loss, this prototype will not reset them automatically.';
      }
    } catch (error) {
      _startupError = 'Could not open secure storage: $error';
    }
    if (mounted) setState(() => _isLoading = false);
    if (!_isSetup && _startupError == null && _biometricEnabled) {
      await _tryBiometric(silent: true);
    }
  }

  Future<SecretKey> _deriveKey(String passphrase, List<int> salt) {
    final kdf = Pbkdf2(
      hmac: Hmac.sha256(),
      iterations: 210000,
      bits: 256,
    );
    return kdf.deriveKeyFromPassword(password: passphrase, nonce: salt);
  }

  List<int> _secureRandomBytes(int length) =>
      List<int>.generate(length, (_) => _random.nextInt(256));

  bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var difference = 0;
    for (var i = 0; i < a.length; i++) {
      difference |= a[i] ^ b[i];
    }
    return difference == 0;
  }

  Future<void> _submitPassphrase() async {
    final passphrase = _passphraseController.text;
    if (passphrase.length < 8) {
      _message('Use a passphrase with at least 8 characters.');
      return;
    }
    if (_isSetup && passphrase != _confirmController.text) {
      _message('The passphrases do not match.');
      return;
    }

    setState(() => _busy = true);
    try {
      if (_isSetup) {
        final salt = _secureRandomBytes(16);
        final key = await _deriveKey(passphrase, salt);
        final keyBytes = await key.extractBytes();
        await _storage.write(key: _saltKey, value: base64Encode(salt));
        await _storage.write(
          key: _masterKeyKey,
          value: base64Encode(keyBytes),
        );
        _vaultKey = key;
        await _prepareVaultDirectory();
      } else {
        final saltText = await _storage.read(key: _saltKey);
        final savedKeyText = await _storage.read(key: _masterKeyKey);
        if (saltText == null || savedKeyText == null) {
          throw StateError('Vault credentials are missing.');
        }
        final key = await _deriveKey(passphrase, base64Decode(saltText));
        final keyBytes = await key.extractBytes();
        if (!_constantTimeEquals(keyBytes, base64Decode(savedKeyText))) {
          _message('Incorrect passphrase.');
          return;
        }
        _vaultKey = key;
      }
      _passphraseController.clear();
      _confirmController.clear();
      await _refreshItems();
    } catch (error) {
      _message('Could not unlock vault: $error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<Directory> _prepareVaultDirectory() async {
    final appDirectory = await getApplicationSupportDirectory();
    final directory = Directory('${appDirectory.path}/indiavault');
    if (!await directory.exists()) await directory.create(recursive: true);
    return directory;
  }

  Future<void> _refreshItems() async {
    final directory = await _prepareVaultDirectory();
    final entries = <VaultItem>[];
    await for (final entity in directory.list()) {
      if (entity is! File || !entity.path.endsWith('.vault')) continue;
      try {
        final decoded = await _decryptFile(entity);
        entries.add(VaultItem(
          file: entity,
          name: decoded.name,
          size: decoded.bytes.length,
        ));
      } catch (_) {
        // Leave unreadable/corrupt items untouched; never silently delete data.
      }
    }
    entries.sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));
    if (mounted) setState(() => _items = entries);
  }

  Future<void> _pickAndEncryptFiles() async {
    try {
      final result = await FilePicker.platform.pickFiles(
        allowMultiple: true,
        withData: true,
        type: FileType.any,
      );
      if (result == null) return;
      setState(() => _busy = true);
      final directory = await _prepareVaultDirectory();
      for (final picked in result.files) {
        final bytes = picked.bytes ??
            (picked.path == null ? null : await File(picked.path!).readAsBytes());
        if (bytes == null) continue;
        final payload = jsonEncode({
          'name': picked.name,
          'bytes': base64Encode(bytes),
          'version': 1,
        });
        final nonce = _secureRandomBytes(12);
        final secretBox = await _cipher.encrypt(
          utf8.encode(payload),
          secretKey: _vaultKey!,
          nonce: nonce,
          aad: _aad,
        );
        final envelope = jsonEncode({
          'version': 1,
          'nonce': base64Encode(secretBox.nonce),
          'ciphertext': base64Encode(secretBox.cipherText),
          'mac': base64Encode(secretBox.mac.bytes),
        });
        final id = base64UrlEncode(_secureRandomBytes(18)).replaceAll('=', '');
        await File('${directory.path}/$id.vault')
            .writeAsString(envelope, flush: true);
      }
      await _refreshItems();
      _message('Files encrypted and added to your vault.');
    } catch (error) {
      _message('Could not add files: $error');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<DecryptedFile> _decryptFile(File file) async {
    final envelope = jsonDecode(await file.readAsString()) as Map<String, dynamic>;
    final box = SecretBox(
      base64Decode(envelope['ciphertext'] as String),
      nonce: base64Decode(envelope['nonce'] as String),
      mac: Mac(base64Decode(envelope['mac'] as String)),
    );
    final clearBytes = await _cipher.decrypt(
      box,
      secretKey: _vaultKey!,
      aad: _aad,
    );
    final payload = jsonDecode(utf8.decode(clearBytes)) as Map<String, dynamic>;
    return DecryptedFile(
      name: payload['name'] as String,
      bytes: base64Decode(payload['bytes'] as String),
    );
  }

  Future<void> _exportItem(VaultItem item) async {
    try {
      final clear = await _decryptFile(item.file);
      await FilePicker.platform.saveFile(
        dialogTitle: 'Save decrypted file',
        fileName: clear.name,
        bytes: Uint8List.fromList(clear.bytes),
      );
      _message('File exported.');
    } catch (error) {
      _message('Could not export file: $error');
    }
  }

  Future<void> _deleteItem(VaultItem item) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete encrypted file?'),
        content: Text('Remove “${item.name}” from this vault?'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton.tonal(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await item.file.delete();
      await _refreshItems();
    } catch (error) {
      _message('Could not delete file: $error');
    }
  }

  Future<void> _toggleBiometrics() async {
    if (_biometricEnabled) {
      await _storage.write(key: _biometricKey, value: 'false');
      setState(() => _biometricEnabled = false);
      _message('Biometric unlock disabled.');
      return;
    }
    try {
      final supported = await _auth.isDeviceSupported();
      final canCheck = await _auth.canCheckBiometrics;
      if (!supported || !canCheck) {
        _message('Biometrics are not available on this device.');
        return;
      }
      final authenticated = await _auth.authenticate(
        localizedReason: 'Confirm to enable biometric unlock for Indiavault',
        options: const AuthenticationOptions(biometricOnly: true),
      );
      if (!authenticated) return;
      await _storage.write(key: _biometricKey, value: 'true');
      setState(() => _biometricEnabled = true);
      _message('Biometric unlock enabled on this device.');
    } catch (error) {
      _message('Could not enable biometrics: $error');
    }
  }

  Future<void> _tryBiometric({bool silent = false}) async {
    try {
      final authenticated = await _auth.authenticate(
        localizedReason: 'Unlock your Indiavault',
        options: const AuthenticationOptions(biometricOnly: true),
      );
      if (!authenticated) return;
      final savedKey = await _storage.read(key: _masterKeyKey);
      if (savedKey == null) throw StateError('Vault key is missing.');
      _vaultKey = SecretKey(base64Decode(savedKey));
      await _refreshItems();
    } catch (error) {
      if (!silent) _message('Biometric unlock failed: $error');
    }
  }

  void _lock() => setState(() {
        _vaultKey = null;
        _items = [];
      });

  void _message(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  String _formatSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }

  @override
  Widget build(BuildContext context) {
    if (_isLoading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_startupError != null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Indiavault')),
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Text(_startupError!, textAlign: TextAlign.center),
          ),
        ),
      );
    }
    if (_vaultKey != null) return _buildVault();
    return _buildUnlock();
  }

  Widget _buildUnlock() => Scaffold(
        body: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: ListView(
              shrinkWrap: true,
              padding: const EdgeInsets.all(24),
              children: [
                const Icon(Icons.shield_moon, size: 72),
                const SizedBox(height: 16),
                Text(
                  _isSetup ? 'Create your vault' : 'Unlock Indiavault',
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.headlineMedium,
                ),
                const SizedBox(height: 8),
                Text(
                  _isSetup
                      ? 'Choose a strong passphrase. It encrypts your files on this device.'
                      : 'Your files stay encrypted until you unlock the vault.',
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 28),
                TextField(
                  controller: _passphraseController,
                  obscureText: true,
                  autofillHints: const [AutofillHints.newPassword],
                  decoration: const InputDecoration(
                    labelText: 'Passphrase (8+ characters)',
                    border: OutlineInputBorder(),
                  ),
                  onSubmitted: (_) => _submitPassphrase(),
                ),
                if (_isSetup) ...[
                  const SizedBox(height: 12),
                  TextField(
                    controller: _confirmController,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: 'Confirm passphrase',
                      border: OutlineInputBorder(),
                    ),
                    onSubmitted: (_) => _submitPassphrase(),
                  ),
                ],
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: _busy ? null : _submitPassphrase,
                  icon: _busy
                      ? const SizedBox.square(
                          dimension: 18,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.lock_open),
                  label: Text(_isSetup ? 'Create vault' : 'Unlock'),
                ),
                if (!_isSetup && _biometricEnabled) ...[
                  const SizedBox(height: 12),
                  OutlinedButton.icon(
                    onPressed: _busy ? null : _tryBiometric,
                    icon: const Icon(Icons.fingerprint),
                    label: const Text('Unlock with biometrics'),
                  ),
                ],
                const SizedBox(height: 20),
                const Text(
                  'Important: if you forget your passphrase and biometric unlock is unavailable, the encrypted files cannot be recovered.',
                  textAlign: TextAlign.center,
                  style: TextStyle(fontSize: 12),
                ),
              ],
            ),
          ),
        ),
      );

  Widget _buildVault() => Scaffold(
        appBar: AppBar(
          title: const Text('Indiavault'),
          actions: [
            IconButton(
              tooltip: _biometricEnabled
                  ? 'Disable biometric unlock'
                  : 'Enable biometric unlock',
              onPressed: _toggleBiometrics,
              icon: Icon(
                _biometricEnabled ? Icons.fingerprint : Icons.fingerprint_outlined,
              ),
            ),
            IconButton(
              tooltip: 'Lock vault',
              onPressed: _lock,
              icon: const Icon(Icons.lock),
            ),
          ],
        ),
        floatingActionButton: FloatingActionButton.extended(
          onPressed: _busy ? null : _pickAndEncryptFiles,
          icon: const Icon(Icons.add),
          label: const Text('Add files'),
        ),
        body: _busy
            ? const Center(child: CircularProgressIndicator())
            : _items.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(32),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(Icons.folder_off_outlined, size: 56),
                          const SizedBox(height: 12),
                          Text('Your vault is empty',
                              style: Theme.of(context).textTheme.titleLarge),
                          const SizedBox(height: 8),
                          const Text(
                            'Add files to encrypt them and store them inside the app.',
                            textAlign: TextAlign.center,
                          ),
                        ],
                      ),
                    ),
                  )
                : RefreshIndicator(
                    onRefresh: _refreshItems,
                    child: ListView.separated(
                      padding: const EdgeInsets.fromLTRB(16, 8, 16, 96),
                      itemCount: _items.length,
                      separatorBuilder: (_, __) => const Divider(height: 1),
                      itemBuilder: (context, index) {
                        final item = _items[index];
                        return ListTile(
                          leading: const CircleAvatar(
                            child: Icon(Icons.enhanced_encryption),
                          ),
                          title: Text(item.name, maxLines: 1, overflow: TextOverflow.ellipsis),
                          subtitle: Text(_formatSize(item.size)),
                          trailing: PopupMenuButton<String>(
                            onSelected: (value) {
                              if (value == 'export') _exportItem(item);
                              if (value == 'delete') _deleteItem(item);
                            },
                            itemBuilder: (_) => const [
                              PopupMenuItem(
                                value: 'export',
                                child: ListTile(
                                  leading: Icon(Icons.file_download_outlined),
                                  title: Text('Export decrypted copy'),
                                ),
                              ),
                              PopupMenuItem(
                                value: 'delete',
                                child: ListTile(
                                  leading: Icon(Icons.delete_outline),
                                  title: Text('Delete from vault'),
                                ),
                              ),
                            ],
                          ),
                        );
                      },
                    ),
                  ),
      );
}

class VaultItem {
  const VaultItem({required this.file, required this.name, required this.size});
  final File file;
  final String name;
  final int size;
}

class DecryptedFile {
  const DecryptedFile({required this.name, required this.bytes});
  final String name;
  final List<int> bytes;
}
