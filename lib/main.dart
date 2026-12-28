import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:cryptography/cryptography.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

const storage = FlutterSecureStorage();
final aes = AesGcm.with256bits();
late final List<String> words;

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final list = await rootBundle.loadString('assets/english.txt');
  words = list.trim().split(RegExp(r'\s+'));
  runApp(const MaterialApp(
    debugShowCheckedModeBanner: false,
    home: Directionality(textDirection: TextDirection.rtl, child: Home()),
  ));
}

// Bytes -> words (11 bits each). A single 1 bit marks the end of the data.
String toWords(List<int> bytes) {
  var bits = '${bytes.map((b) => b.toRadixString(2).padLeft(8, '0')).join()}1';
  bits = bits.padRight((bits.length + 10) ~/ 11 * 11, '0');
  return [
    for (var i = 0; i < bits.length; i += 11)
      words[int.parse(bits.substring(i, i + 11), radix: 2)]
  ].join(' ');
}

List<int> fromWords(String text) {
  var bits = text.toLowerCase().split(RegExp(r'\s+')).map((w) {
    final i = words.indexOf(w);
    if (i < 0) throw const FormatException();
    return i.toRadixString(2).padLeft(11, '0');
  }).join();
  bits = bits.substring(0, bits.lastIndexOf('1'));
  return [
    for (var i = 0; i + 8 <= bits.length; i += 8)
      int.parse(bits.substring(i, i + 8), radix: 2)
  ];
}

Future<String> encryptText(String text, List<int> key, bool asWords) async {
  final raw = utf8.encode(text);
  final zipped = ZLibCodec(raw: true).encode(raw);
  final data = zipped.length < raw.length ? [1, ...zipped] : [0, ...raw];
  final box = await aes.encrypt(data, secretKey: SecretKey(key));
  final out = box.concatenation();
  return asWords ? toWords(out) : base64Url.encode(out).replaceAll('=', '');
}

Future<String> decryptText(String input, List<int> key) async {
  final text = input.trim();
  final bytes = text.contains(RegExp(r'\s'))
      ? fromWords(text)
      : base64Url.decode(base64Url.normalize(text));
  final box =
      SecretBox.fromConcatenation(bytes, nonceLength: 12, macLength: 16);
  final data = await aes.decrypt(box, secretKey: SecretKey(key));
  final body = data.sublist(1);
  return utf8
      .decode(data[0] == 1 ? ZLibCodec(raw: true).decode(body) : body);
}

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  final input = TextEditingController();
  final keyField = TextEditingController();
  String output = '';
  bool asWords = true;

  @override
  void initState() {
    super.initState();
    storage.read(key: 'k').then((v) => keyField.text = v ?? '');
  }

  void show(String message) => ScaffoldMessenger.of(context)
      .showSnackBar(SnackBar(content: Text(message)));

  Future<List<int>?> readKey() async {
    try {
      final k = base64Url.decode(base64Url.normalize(keyField.text.trim()));
      if (k.length != 32) throw const FormatException();
      await storage.write(key: 'k', value: keyField.text.trim());
      return k;
    } catch (_) {
      show('کلید معتبر نیست');
      return null;
    }
  }

  Future<void> newKey() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        content: const Text(
            'کلید فعلی پاک می‌شود و پیام‌های قبلی دیگر باز نمی‌شوند. ادامه؟'),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(c, false),
              child: const Text('نه')),
          TextButton(
              onPressed: () => Navigator.pop(c, true),
              child: const Text('بله')),
        ],
      ),
    );
    if (ok != true) return;
    final r = Random.secure();
    keyField.text = base64Url.encode(List.generate(32, (_) => r.nextInt(256)));
    await readKey();
  }

  Future<void> run(bool encrypting) async {
    final key = await readKey();
    if (key == null || input.text.isEmpty) return;
    try {
      final result = encrypting
          ? await encryptText(input.text, key, asWords)
          : await decryptText(input.text, key);
      setState(() => output = result);
    } catch (_) {
      setState(() => output = '');
      show('باز نشد: کلید یا متن اشتباه است');
    }
  }

  void copy(String text) {
    Clipboard.setData(ClipboardData(text: text));
    show('کپی شد');
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('رمز')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          TextField(
            controller: keyField,
            obscureText: true,
            decoration: const InputDecoration(labelText: 'کلید مشترک'),
          ),
          Row(children: [
            TextButton(onPressed: newKey, child: const Text('کلید جدید')),
            TextButton(
                onPressed: () => copy(keyField.text),
                child: const Text('کپی کلید')),
          ]),
          TextField(
            controller: input,
            minLines: 3,
            maxLines: 8,
            decoration: const InputDecoration(
                labelText: 'متن', border: OutlineInputBorder()),
          ),
          SwitchListTile(
            title: const Text('خروجی کلمه‌ای'),
            value: asWords,
            onChanged: (v) => setState(() => asWords = v),
          ),
          Row(children: [
            Expanded(
                child: FilledButton(
                    onPressed: () => run(true), child: const Text('رمز کن'))),
            const SizedBox(width: 12),
            Expanded(
                child: OutlinedButton(
                    onPressed: () => run(false), child: const Text('باز کن'))),
          ]),
          const SizedBox(height: 16),
          SelectableText(output, textDirection: TextDirection.ltr),
          if (output.isNotEmpty)
            TextButton(
                onPressed: () => copy(output), child: const Text('کپی نتیجه')),
        ],
      ),
    );
  }
}
