import 'dart:convert';
import 'dart:io';
import 'client-contract.dart';
final _ray = RegExp(r'^[a-f0-9]{16}(?:-[A-Z]{3})?$');
const _failurePath = 'qualification/common-horizon-first-failure.json';
const _reasons = {'empty-body', 'invalid-json', 'missing-envelope'};
// Only a primitive string may reach a RegExp test. A non-string would be coerced by toString and could smuggle a
// value past the pattern, so it is refused before the test rather than after it.
String? _asRay(Object? value) => value is String && _ray.hasMatch(value) ? value : null;
Map<String, Object?> _evidence(HttpClientResponse? response, {String? failure, String? reason, bool empty = false}) {
 final id = response?.headers['cf-ray'];
 final type = response?.headers['content-type']?.firstOrNull?.split(';').first.trim().toLowerCase();
 final media = empty ? 'empty' : switch (type) {'text/html' => 'html', 'application/json' => 'json', 'text/plain' => 'text', _ => 'other'};
 final status = response?.statusCode;
 final String responseClass;
 if (failure == 'no-attempt') {
  responseClass = 'no-attempt';
 } else if (failure == 'transport') {
  responseClass = 'no-response';
 } else if (failure == 'body-read') {
  responseClass = 'body-read/$media';
 } else if (failure == 'unclassified') {
  responseClass = 'unclassified-error';
 } else if (status != null && status >= 100 && status <= 599) {
  responseClass = status != 200 ? 'http-$status/$media' : 'malformed-200/$media/${_reasons.contains(reason) ? reason : 'invalid-json'}';
 } else {
  responseClass = 'unknown-response';
 }
 return {'responseClass': responseClass, 'providerRequestId': id != null && id.length == 1 ? _asRay(id.single) : null};
}
Never _fail(HttpClientResponse? response, int ordinal, {String? failure, String? reason, bool empty = false}) {
 final row = {'stage': 'dart-batch', 'ordinal': ordinal, ..._evidence(response, failure: failure, reason: reason, empty: empty)};
 try { final file = File(_failurePath); if (!file.existsSync()) file.writeAsStringSync(jsonEncode(row)); } catch (_) {}
 throw StateError(jsonEncode(row));
}
Future<void> main(List<String> args) async {
 var attempt = 0;
 try {
  final fixture=jsonDecode(File('qualification/fixture.json').readAsStringSync()) as Map;
  final ids=(fixture['ids'] as List).cast<String>().take(3).toSet();
  final uri=Uri.parse('${args.single}/v1/manage/totp-codes').replace(queryParameters:{'entry':ids.toList(),'window':'600'});
  final results=<Map<String,dynamic>>[];
  final client=HttpClient(), watch=Stopwatch()..start();
  final store=BatchCodeStore(monotonicMilliseconds:()=>watch.elapsedMilliseconds);
  const policy=BatchPolicy(maxEntries:3,maxTotalCodes:100,minPeriodSeconds:20,maxPeriodSeconds:86400,maxWindowSeconds:600,minRemainingMs:1);
  try {for(var i=0;i<2;i++) {
   final ticket=store.begin(ids);
   attempt=i+1;
   // One request per step. An inherited redirect is not followed: it is a classified failure.
   // The request is a read-only GET, so a route that answers a brief Cloudflare 404 is retried rather than
   // measured: on 2026-12-24 a request mid-run got that 404 after four good ones, which no readiness wait before
   // the first request can prevent. A 404 that survives three retries is still a failure, and nothing here can
   // replay a mutating call, because every request this client makes is a GET.
   HttpClientResponse? response;
   var transient=0;
   String text;
   Map envelope;
   for(;;) {
    try {final req=await client.getUrl(uri);req.followRedirects=false;req.headers.set('Authorization','Bearer ${fixture['access']}');response=await req.close();}
    catch (_) {_fail(null,attempt,failure:'transport');}
    try {text=await utf8.decoder.bind(response!).join();}
    catch (_) {_fail(response,attempt,failure:'body-read');}
    try {envelope=jsonDecode(text) as Map;break;}
    catch (_) {
     if(response!.statusCode==404&&transient<3){transient++;stdout.writeln(jsonEncode({'attempt':attempt,'transientRetry':transient,'status':404}));await Future<void>.delayed(const Duration(seconds:3));continue;}
     _fail(response,attempt,reason:text.isEmpty?'empty-body':'invalid-json',empty:text.isEmpty);
    }
   }
   if(response!.statusCode!=200)_fail(response,attempt,empty:text.isEmpty);
   // A 200 whose envelope has no body object is a malformed response, not a raw exception.
   if(envelope['body'] is! Map)_fail(response,attempt,reason:'missing-envelope');
   results.add({'requestId':envelope['requestId'],'kind':'dart','isolateId':envelope['isolateId'],'requestOrdinal':envelope['requestOrdinal'],'totalCodes':(envelope['body'] as Map)['totalCodes']});
   if(!store.accept(ticket,envelope['body'],policy:policy))throw StateError('Rejected response');
   if(!ids.every((id)=>store.current(id)!=null))throw StateError('Missing current code');
   stdout.writeln(jsonEncode({'client':'exact Dart BatchCodeStore','status':response.statusCode,'accounts':ids.length,'copyableCurrentCodes':store.available().length,'totalCodes':envelope['body']['totalCodes']}));
  }
  File('qualification/dart-result.json').writeAsStringSync(jsonEncode({'results':results}));
  }finally {client.close(force:true);store.clear();}
 } catch (error) {
  // A failure before any request leaves the run unattempted; anything else that escaped classification is still bounded.
  if (!File(_failurePath).existsSync()) _fail(null, attempt == 0 ? 1 : attempt, failure: attempt == 0 ? 'no-attempt' : 'unclassified');
  rethrow;
 }
}
