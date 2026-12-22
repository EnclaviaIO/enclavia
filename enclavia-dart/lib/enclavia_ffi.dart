// ignore_for_file: unused_import

library enclavia_dart;

import "dart:async";
import "dart:convert";
import "dart:ffi";
import "dart:io" show Platform, File, Directory;
import "dart:isolate";
import "dart:typed_data";
import "package:ffi/ffi.dart";
import "uniffi_runtime.dart";
export "uniffi_runtime.dart";

class ConnectOptions {
  final bool? debugMode;
  final TrustUpgrades? trustUpgrades;
  ConnectOptions({this.debugMode, this.trustUpgrades});
}

class FfiConverterConnectOptions {
  static ConnectOptions lift(RustBuffer buf) {
    return FfiConverterConnectOptions.read(buf.asUint8List()).value;
  }

  static LiftRetVal<ConnectOptions> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final debugMode_lifted = FfiConverterOptionalBool.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final debugMode = debugMode_lifted.value;
    new_offset += debugMode_lifted.bytesRead;
    final trustUpgrades_lifted = FfiConverterOptionalTrustUpgrades.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final trustUpgrades = trustUpgrades_lifted.value;
    new_offset += trustUpgrades_lifted.bytesRead;
    return LiftRetVal(
      ConnectOptions(debugMode: debugMode, trustUpgrades: trustUpgrades),
      new_offset - buf.offsetInBytes,
    );
  }

  static RustBuffer lower(ConnectOptions value) {
    final total_length =
        FfiConverterOptionalBool.allocationSize(value.debugMode) +
        FfiConverterOptionalTrustUpgrades.allocationSize(value.trustUpgrades) +
        0;
    final buf = Uint8List(total_length);
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(ConnectOptions value, Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    new_offset += FfiConverterOptionalBool.write(
      value.debugMode,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterOptionalTrustUpgrades.write(
      value.trustUpgrades,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset - buf.offsetInBytes;
  }

  static int allocationSize(ConnectOptions value) {
    return FfiConverterOptionalBool.allocationSize(value.debugMode) +
        FfiConverterOptionalTrustUpgrades.allocationSize(value.trustUpgrades) +
        0;
  }
}

class FetchOptions {
  final List<Header>? headers;
  final Uint8List? body;
  FetchOptions({this.headers, this.body});
}

class FfiConverterFetchOptions {
  static FetchOptions lift(RustBuffer buf) {
    return FfiConverterFetchOptions.read(buf.asUint8List()).value;
  }

  static LiftRetVal<FetchOptions> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final headers_lifted = FfiConverterOptionalSequenceHeader.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final headers = headers_lifted.value;
    new_offset += headers_lifted.bytesRead;
    final body_lifted = FfiConverterOptionalUint8List.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final body = body_lifted.value;
    new_offset += body_lifted.bytesRead;
    return LiftRetVal(
      FetchOptions(headers: headers, body: body),
      new_offset - buf.offsetInBytes,
    );
  }

  static RustBuffer lower(FetchOptions value) {
    final total_length =
        FfiConverterOptionalSequenceHeader.allocationSize(value.headers) +
        FfiConverterOptionalUint8List.allocationSize(value.body) +
        0;
    final buf = Uint8List(total_length);
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(FetchOptions value, Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    new_offset += FfiConverterOptionalSequenceHeader.write(
      value.headers,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterOptionalUint8List.write(
      value.body,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset - buf.offsetInBytes;
  }

  static int allocationSize(FetchOptions value) {
    return FfiConverterOptionalSequenceHeader.allocationSize(value.headers) +
        FfiConverterOptionalUint8List.allocationSize(value.body) +
        0;
  }
}

class FetchResponse {
  final int status;
  final List<Header> headers;
  final Uint8List body;
  FetchResponse({
    required this.status,
    required this.headers,
    required this.body,
  });
}

class FfiConverterFetchResponse {
  static FetchResponse lift(RustBuffer buf) {
    return FfiConverterFetchResponse.read(buf.asUint8List()).value;
  }

  static LiftRetVal<FetchResponse> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final status_lifted = FfiConverterUInt16.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final status = status_lifted.value;
    new_offset += status_lifted.bytesRead;
    final headers_lifted = FfiConverterSequenceHeader.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final headers = headers_lifted.value;
    new_offset += headers_lifted.bytesRead;
    final body_lifted = FfiConverterUint8List.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final body = body_lifted.value;
    new_offset += body_lifted.bytesRead;
    return LiftRetVal(
      FetchResponse(status: status, headers: headers, body: body),
      new_offset - buf.offsetInBytes,
    );
  }

  static RustBuffer lower(FetchResponse value) {
    final total_length =
        FfiConverterUInt16.allocationSize(value.status) +
        FfiConverterSequenceHeader.allocationSize(value.headers) +
        FfiConverterUint8List.allocationSize(value.body) +
        0;
    final buf = Uint8List(total_length);
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(FetchResponse value, Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    new_offset += FfiConverterUInt16.write(
      value.status,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterSequenceHeader.write(
      value.headers,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterUint8List.write(
      value.body,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset - buf.offsetInBytes;
  }

  static int allocationSize(FetchResponse value) {
    return FfiConverterUInt16.allocationSize(value.status) +
        FfiConverterSequenceHeader.allocationSize(value.headers) +
        FfiConverterUint8List.allocationSize(value.body) +
        0;
  }
}

class Header {
  final String name;
  final String value;
  Header({required this.name, required this.value});
}

class FfiConverterHeader {
  static Header lift(RustBuffer buf) {
    return FfiConverterHeader.read(buf.asUint8List()).value;
  }

  static LiftRetVal<Header> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final name_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final name = name_lifted.value;
    new_offset += name_lifted.bytesRead;
    final value_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final value = value_lifted.value;
    new_offset += value_lifted.bytesRead;
    return LiftRetVal(
      Header(name: name, value: value),
      new_offset - buf.offsetInBytes,
    );
  }

  static RustBuffer lower(Header value) {
    final total_length =
        FfiConverterString.allocationSize(value.name) +
        FfiConverterString.allocationSize(value.value) +
        0;
    final buf = Uint8List(total_length);
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(Header value, Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    new_offset += FfiConverterString.write(
      value.name,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterString.write(
      value.value,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset - buf.offsetInBytes;
  }

  static int allocationSize(Header value) {
    return FfiConverterString.allocationSize(value.name) +
        FfiConverterString.allocationSize(value.value) +
        0;
  }
}

class Pcrs {
  final Uint8List pcr0;
  final Uint8List pcr1;
  final Uint8List pcr2;
  Pcrs({required this.pcr0, required this.pcr1, required this.pcr2});
}

class FfiConverterPcrs {
  static Pcrs lift(RustBuffer buf) {
    return FfiConverterPcrs.read(buf.asUint8List()).value;
  }

  static LiftRetVal<Pcrs> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final pcr0_lifted = FfiConverterUint8List.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final pcr0 = pcr0_lifted.value;
    new_offset += pcr0_lifted.bytesRead;
    final pcr1_lifted = FfiConverterUint8List.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final pcr1 = pcr1_lifted.value;
    new_offset += pcr1_lifted.bytesRead;
    final pcr2_lifted = FfiConverterUint8List.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final pcr2 = pcr2_lifted.value;
    new_offset += pcr2_lifted.bytesRead;
    return LiftRetVal(
      Pcrs(pcr0: pcr0, pcr1: pcr1, pcr2: pcr2),
      new_offset - buf.offsetInBytes,
    );
  }

  static RustBuffer lower(Pcrs value) {
    final total_length =
        FfiConverterUint8List.allocationSize(value.pcr0) +
        FfiConverterUint8List.allocationSize(value.pcr1) +
        FfiConverterUint8List.allocationSize(value.pcr2) +
        0;
    final buf = Uint8List(total_length);
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(Pcrs value, Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    new_offset += FfiConverterUint8List.write(
      value.pcr0,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterUint8List.write(
      value.pcr1,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterUint8List.write(
      value.pcr2,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset - buf.offsetInBytes;
  }

  static int allocationSize(Pcrs value) {
    return FfiConverterUint8List.allocationSize(value.pcr0) +
        FfiConverterUint8List.allocationSize(value.pcr1) +
        FfiConverterUint8List.allocationSize(value.pcr2) +
        0;
  }
}

class TrustUpgrades {
  final String backendUrl;
  final String enclaveId;
  TrustUpgrades({required this.backendUrl, required this.enclaveId});
}

class FfiConverterTrustUpgrades {
  static TrustUpgrades lift(RustBuffer buf) {
    return FfiConverterTrustUpgrades.read(buf.asUint8List()).value;
  }

  static LiftRetVal<TrustUpgrades> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final backendUrl_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final backendUrl = backendUrl_lifted.value;
    new_offset += backendUrl_lifted.bytesRead;
    final enclaveId_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final enclaveId = enclaveId_lifted.value;
    new_offset += enclaveId_lifted.bytesRead;
    return LiftRetVal(
      TrustUpgrades(backendUrl: backendUrl, enclaveId: enclaveId),
      new_offset - buf.offsetInBytes,
    );
  }

  static RustBuffer lower(TrustUpgrades value) {
    final total_length =
        FfiConverterString.allocationSize(value.backendUrl) +
        FfiConverterString.allocationSize(value.enclaveId) +
        0;
    final buf = Uint8List(total_length);
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(TrustUpgrades value, Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    new_offset += FfiConverterString.write(
      value.backendUrl,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterString.write(
      value.enclaveId,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset - buf.offsetInBytes;
  }

  static int allocationSize(TrustUpgrades value) {
    return FfiConverterString.allocationSize(value.backendUrl) +
        FfiConverterString.allocationSize(value.enclaveId) +
        0;
  }
}

abstract class EnclaviaException implements Exception {
  RustBuffer lower();
  int allocationSize();
  int write(Uint8List buf);
}

class FfiConverterEnclaviaException {
  static EnclaviaException lift(RustBuffer buffer) {
    return FfiConverterEnclaviaException.read(buffer.asUint8List()).value;
  }

  static LiftRetVal<EnclaviaException> read(Uint8List buf) {
    final index = buf.buffer.asByteData(buf.offsetInBytes).getInt32(0);
    final subview = Uint8List.view(buf.buffer, buf.offsetInBytes + 4);
    switch (index) {
      case 1:
        final lifted = ClientEnclaviaException.read(subview);
        return LiftRetVal<EnclaviaException>(
          lifted.value,
          lifted.bytesRead - subview.offsetInBytes + 4,
        );
      case 2:
        final lifted = InvalidMethodEnclaviaException.read(subview);
        return LiftRetVal<EnclaviaException>(
          lifted.value,
          lifted.bytesRead - subview.offsetInBytes + 4,
        );
      case 3:
        final lifted = InvalidEnclaveIdEnclaviaException.read(subview);
        return LiftRetVal<EnclaviaException>(
          lifted.value,
          lifted.bytesRead - subview.offsetInBytes + 4,
        );
      default:
        throw UniffiInternalError(
          UniffiInternalError.unexpectedEnumCase,
          "Unable to determine enum variant",
        );
    }
  }

  static RustBuffer lower(EnclaviaException value) {
    return value.lower();
  }

  static int allocationSize(EnclaviaException value) {
    return value.allocationSize();
  }

  static int write(EnclaviaException value, Uint8List buf) {
    return value.write(buf) - buf.offsetInBytes;
  }
}

class ClientEnclaviaException extends EnclaviaException {
  final String message;
  final bool retryable;
  ClientEnclaviaException({
    required String this.message,
    required bool this.retryable,
  });
  ClientEnclaviaException._(String this.message, bool this.retryable);
  static LiftRetVal<ClientEnclaviaException> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final message_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final message = message_lifted.value;
    new_offset += message_lifted.bytesRead;
    final retryable_lifted = FfiConverterBool.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final retryable = retryable_lifted.value;
    new_offset += retryable_lifted.bytesRead;
    return LiftRetVal(
      ClientEnclaviaException._(message, retryable),
      new_offset,
    );
  }

  @override
  RustBuffer lower() {
    final buf = Uint8List(allocationSize());
    write(buf);
    return toRustBuffer(buf);
  }

  @override
  int allocationSize() {
    return FfiConverterString.allocationSize(message) +
        FfiConverterBool.allocationSize(retryable) +
        4;
  }

  @override
  int write(Uint8List buf) {
    buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, 1);
    int new_offset = buf.offsetInBytes + 4;
    new_offset += FfiConverterString.write(
      message,
      Uint8List.view(buf.buffer, new_offset),
    );
    new_offset += FfiConverterBool.write(
      retryable,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset;
  }

  @override
  String toString() {
    return "ClientEnclaviaException($message, $retryable)";
  }
}

class InvalidMethodEnclaviaException extends EnclaviaException {
  final String v0;
  InvalidMethodEnclaviaException(String this.v0);
  InvalidMethodEnclaviaException._(String this.v0);
  static LiftRetVal<InvalidMethodEnclaviaException> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final v0_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final v0 = v0_lifted.value;
    new_offset += v0_lifted.bytesRead;
    return LiftRetVal(InvalidMethodEnclaviaException._(v0), new_offset);
  }

  @override
  RustBuffer lower() {
    final buf = Uint8List(allocationSize());
    write(buf);
    return toRustBuffer(buf);
  }

  @override
  int allocationSize() {
    return FfiConverterString.allocationSize(v0) + 4;
  }

  @override
  int write(Uint8List buf) {
    buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, 2);
    int new_offset = buf.offsetInBytes + 4;
    new_offset += FfiConverterString.write(
      v0,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset;
  }

  @override
  String toString() {
    return "InvalidMethodEnclaviaException($v0)";
  }
}

class InvalidEnclaveIdEnclaviaException extends EnclaviaException {
  final String v0;
  InvalidEnclaveIdEnclaviaException(String this.v0);
  InvalidEnclaveIdEnclaviaException._(String this.v0);
  static LiftRetVal<InvalidEnclaveIdEnclaviaException> read(Uint8List buf) {
    int new_offset = buf.offsetInBytes;
    final v0_lifted = FfiConverterString.read(
      Uint8List.view(buf.buffer, new_offset),
    );
    final v0 = v0_lifted.value;
    new_offset += v0_lifted.bytesRead;
    return LiftRetVal(InvalidEnclaveIdEnclaviaException._(v0), new_offset);
  }

  @override
  RustBuffer lower() {
    final buf = Uint8List(allocationSize());
    write(buf);
    return toRustBuffer(buf);
  }

  @override
  int allocationSize() {
    return FfiConverterString.allocationSize(v0) + 4;
  }

  @override
  int write(Uint8List buf) {
    buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, 3);
    int new_offset = buf.offsetInBytes + 4;
    new_offset += FfiConverterString.write(
      v0,
      Uint8List.view(buf.buffer, new_offset),
    );
    return new_offset;
  }

  @override
  String toString() {
    return "InvalidEnclaveIdEnclaviaException($v0)";
  }
}

class EnclaviaExceptionErrorHandler extends UniffiRustCallStatusErrorHandler {
  @override
  Exception lift(RustBuffer errorBuf) {
    return FfiConverterEnclaviaException.lift(errorBuf);
  }
}

final EnclaviaExceptionErrorHandler enclaviaExceptionErrorHandler =
    EnclaviaExceptionErrorHandler();

abstract class ClientInterface {
  Future<FetchResponse> fetch({
    required String method,
    required String path,
    required FetchOptions? options,
  });
}

final _ClientFinalizer = Finalizer<int>((ptr) {
  rustCall((status) => uniffi_enclavia_ffi_fn_free_client(ptr, status));
});

class Client implements ClientInterface {
  late final int _ptr;
  bool _uniffiDisposed = false;
  Client._(this._ptr) {
    _ClientFinalizer.attach(this, _ptr, detach: this);
  }
  static Future<Client> connect({
    required String url,
    required Pcrs pcrs,
    required ConnectOptions? options,
  }) {
    return uniffiRustCallAsync(
      () => uniffiWithArguments((uniffiArguments) {
        final uniffiArg0 = FfiConverterString.lower(url);
        final uniffiArg1 = FfiConverterPcrs.lower(pcrs);
        final uniffiArg2 = FfiConverterOptionalConnectOptions.lower(options);
        return uniffiArguments.call(
          () => uniffi_enclavia_ffi_fn_constructor_client_connect(
            uniffiArg0,
            uniffiArg1,
            uniffiArg2,
          ),
        );
      }),
      ffi_enclavia_ffi_rust_future_poll_u64,
      ffi_enclavia_ffi_rust_future_complete_u64,
      ffi_enclavia_ffi_rust_future_free_u64,
      (int handle) => Client._(handle),
      enclaviaExceptionErrorHandler,
    );
  }

  factory Client.lift(int ptr) {
    return Client._(ptr);
  }
  int uniffiClonePointer() {
    if (_uniffiDisposed) {
      throw StateError("Cannot use a disposed Client");
    }
    final pointer = rustCall(
      (status) => uniffi_enclavia_ffi_fn_clone_client(_ptr, status),
    );
    UniffiArgumentScope.current?.own(
      (status) => uniffi_enclavia_ffi_fn_free_client(pointer, status),
    );
    return pointer;
  }

  void dispose() {
    if (_uniffiDisposed) {
      return;
    }
    final status = calloc<RustCallStatus>();
    _uniffiDisposed = true;
    _ClientFinalizer.detach(this);
    try {
      uniffi_enclavia_ffi_fn_free_client(_ptr, status);
      checkCallStatus(NullRustCallStatusErrorHandler(), status);
    } finally {
      calloc.free(status);
    }
  }

  Future<FetchResponse> fetch({
    required String method,
    required String path,
    required FetchOptions? options,
  }) {
    return uniffiRustCallAsync(
      () => uniffiWithArguments((uniffiArguments) {
        final uniffiArg0 = uniffiClonePointer();
        final uniffiArg1 = FfiConverterString.lower(method);
        final uniffiArg2 = FfiConverterString.lower(path);
        final uniffiArg3 = FfiConverterOptionalFetchOptions.lower(options);
        return uniffiArguments.call(
          () => uniffi_enclavia_ffi_fn_method_client_fetch(
            uniffiArg0,
            uniffiArg1,
            uniffiArg2,
            uniffiArg3,
          ),
        );
      }),
      ffi_enclavia_ffi_rust_future_poll_rust_buffer,
      ffi_enclavia_ffi_rust_future_complete_rust_buffer,
      ffi_enclavia_ffi_rust_future_free_rust_buffer,
      FfiConverterFetchResponse.lift,
      enclaviaExceptionErrorHandler,
    );
  }
}

class FfiConverterClient {
  static Client lift(int ptr) {
    return Client.lift(ptr);
  }

  static int lower(Client value) {
    return value.uniffiClonePointer();
  }

  static int allocationSize(Client value) {
    return 8;
  }

  static LiftRetVal<Client> read(Uint8List buf) {
    final handle = buf.buffer.asByteData(buf.offsetInBytes).getInt64(0);
    return LiftRetVal(Client.lift(handle), 8);
  }

  static int write(Client value, Uint8List buf) {
    final handle = lower(value);
    buf.buffer.asByteData(buf.offsetInBytes).setInt64(0, handle);
    return 8;
  }
}

class FfiConverterBool {
  static bool lift(int value) {
    return value == 1;
  }

  static int lower(bool value) {
    return value ? 1 : 0;
  }

  static LiftRetVal<bool> read(Uint8List buf) {
    return LiftRetVal(FfiConverterBool.lift(buf.first), 1);
  }

  static RustBuffer lowerIntoRustBuffer(bool value) {
    return toRustBuffer(Uint8List.fromList([FfiConverterBool.lower(value)]));
  }

  static int allocationSize([bool value = false]) {
    return 1;
  }

  static int write(bool value, Uint8List buf) {
    buf.setAll(0, [value ? 1 : 0]);
    return allocationSize();
  }
}

class FfiConverterOptionalBool {
  static bool? lift(RustBuffer buf) {
    return FfiConverterOptionalBool.read(buf.asUint8List()).value;
  }

  static LiftRetVal<bool?> read(Uint8List buf) {
    if (ByteData.view(buf.buffer, buf.offsetInBytes).getInt8(0) == 0) {
      return LiftRetVal(null, 1);
    }
    final result = FfiConverterBool.read(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
    );
    return LiftRetVal<bool?>(result.value, result.bytesRead + 1);
  }

  static int allocationSize([bool? value]) {
    if (value == null) {
      return 1;
    }
    return FfiConverterBool.allocationSize(value) + 1;
  }

  static RustBuffer lower(bool? value) {
    if (value == null) {
      return toRustBuffer(Uint8List.fromList([0]));
    }
    final length = FfiConverterOptionalBool.allocationSize(value);
    final buf = Uint8List(length);
    FfiConverterOptionalBool.write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(bool? value, Uint8List buf) {
    if (value == null) {
      buf[0] = 0;
      return 1;
    }
    buf[0] = 1;
    return FfiConverterBool.write(
          value,
          Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
        ) +
        1;
  }
}

class FfiConverterOptionalConnectOptions {
  static ConnectOptions? lift(RustBuffer buf) {
    return FfiConverterOptionalConnectOptions.read(buf.asUint8List()).value;
  }

  static LiftRetVal<ConnectOptions?> read(Uint8List buf) {
    if (ByteData.view(buf.buffer, buf.offsetInBytes).getInt8(0) == 0) {
      return LiftRetVal(null, 1);
    }
    final result = FfiConverterConnectOptions.read(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
    );
    return LiftRetVal<ConnectOptions?>(result.value, result.bytesRead + 1);
  }

  static int allocationSize([ConnectOptions? value]) {
    if (value == null) {
      return 1;
    }
    return FfiConverterConnectOptions.allocationSize(value) + 1;
  }

  static RustBuffer lower(ConnectOptions? value) {
    if (value == null) {
      return toRustBuffer(Uint8List.fromList([0]));
    }
    final length = FfiConverterOptionalConnectOptions.allocationSize(value);
    final buf = Uint8List(length);
    FfiConverterOptionalConnectOptions.write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(ConnectOptions? value, Uint8List buf) {
    if (value == null) {
      buf[0] = 0;
      return 1;
    }
    buf[0] = 1;
    return FfiConverterConnectOptions.write(
          value,
          Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
        ) +
        1;
  }
}

class FfiConverterOptionalFetchOptions {
  static FetchOptions? lift(RustBuffer buf) {
    return FfiConverterOptionalFetchOptions.read(buf.asUint8List()).value;
  }

  static LiftRetVal<FetchOptions?> read(Uint8List buf) {
    if (ByteData.view(buf.buffer, buf.offsetInBytes).getInt8(0) == 0) {
      return LiftRetVal(null, 1);
    }
    final result = FfiConverterFetchOptions.read(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
    );
    return LiftRetVal<FetchOptions?>(result.value, result.bytesRead + 1);
  }

  static int allocationSize([FetchOptions? value]) {
    if (value == null) {
      return 1;
    }
    return FfiConverterFetchOptions.allocationSize(value) + 1;
  }

  static RustBuffer lower(FetchOptions? value) {
    if (value == null) {
      return toRustBuffer(Uint8List.fromList([0]));
    }
    final length = FfiConverterOptionalFetchOptions.allocationSize(value);
    final buf = Uint8List(length);
    FfiConverterOptionalFetchOptions.write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(FetchOptions? value, Uint8List buf) {
    if (value == null) {
      buf[0] = 0;
      return 1;
    }
    buf[0] = 1;
    return FfiConverterFetchOptions.write(
          value,
          Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
        ) +
        1;
  }
}

class FfiConverterOptionalSequenceHeader {
  static List<Header>? lift(RustBuffer buf) {
    return FfiConverterOptionalSequenceHeader.read(buf.asUint8List()).value;
  }

  static LiftRetVal<List<Header>?> read(Uint8List buf) {
    if (ByteData.view(buf.buffer, buf.offsetInBytes).getInt8(0) == 0) {
      return LiftRetVal(null, 1);
    }
    final result = FfiConverterSequenceHeader.read(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
    );
    return LiftRetVal<List<Header>?>(result.value, result.bytesRead + 1);
  }

  static int allocationSize([List<Header>? value]) {
    if (value == null) {
      return 1;
    }
    return FfiConverterSequenceHeader.allocationSize(value) + 1;
  }

  static RustBuffer lower(List<Header>? value) {
    if (value == null) {
      return toRustBuffer(Uint8List.fromList([0]));
    }
    final length = FfiConverterOptionalSequenceHeader.allocationSize(value);
    final buf = Uint8List(length);
    FfiConverterOptionalSequenceHeader.write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(List<Header>? value, Uint8List buf) {
    if (value == null) {
      buf[0] = 0;
      return 1;
    }
    buf[0] = 1;
    return FfiConverterSequenceHeader.write(
          value,
          Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
        ) +
        1;
  }
}

class FfiConverterOptionalTrustUpgrades {
  static TrustUpgrades? lift(RustBuffer buf) {
    return FfiConverterOptionalTrustUpgrades.read(buf.asUint8List()).value;
  }

  static LiftRetVal<TrustUpgrades?> read(Uint8List buf) {
    if (ByteData.view(buf.buffer, buf.offsetInBytes).getInt8(0) == 0) {
      return LiftRetVal(null, 1);
    }
    final result = FfiConverterTrustUpgrades.read(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
    );
    return LiftRetVal<TrustUpgrades?>(result.value, result.bytesRead + 1);
  }

  static int allocationSize([TrustUpgrades? value]) {
    if (value == null) {
      return 1;
    }
    return FfiConverterTrustUpgrades.allocationSize(value) + 1;
  }

  static RustBuffer lower(TrustUpgrades? value) {
    if (value == null) {
      return toRustBuffer(Uint8List.fromList([0]));
    }
    final length = FfiConverterOptionalTrustUpgrades.allocationSize(value);
    final buf = Uint8List(length);
    FfiConverterOptionalTrustUpgrades.write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(TrustUpgrades? value, Uint8List buf) {
    if (value == null) {
      buf[0] = 0;
      return 1;
    }
    buf[0] = 1;
    return FfiConverterTrustUpgrades.write(
          value,
          Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
        ) +
        1;
  }
}

class FfiConverterOptionalUint8List {
  static Uint8List? lift(RustBuffer buf) {
    return FfiConverterOptionalUint8List.read(buf.asUint8List()).value;
  }

  static LiftRetVal<Uint8List?> read(Uint8List buf) {
    if (ByteData.view(buf.buffer, buf.offsetInBytes).getInt8(0) == 0) {
      return LiftRetVal(null, 1);
    }
    final result = FfiConverterUint8List.read(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
    );
    return LiftRetVal<Uint8List?>(result.value, result.bytesRead + 1);
  }

  static int allocationSize([Uint8List? value]) {
    if (value == null) {
      return 1;
    }
    return FfiConverterUint8List.allocationSize(value) + 1;
  }

  static RustBuffer lower(Uint8List? value) {
    if (value == null) {
      return toRustBuffer(Uint8List.fromList([0]));
    }
    final length = FfiConverterOptionalUint8List.allocationSize(value);
    final buf = Uint8List(length);
    FfiConverterOptionalUint8List.write(value, buf);
    return toRustBuffer(buf);
  }

  static int write(Uint8List? value, Uint8List buf) {
    if (value == null) {
      buf[0] = 0;
      return 1;
    }
    buf[0] = 1;
    return FfiConverterUint8List.write(
          value,
          Uint8List.view(buf.buffer, buf.offsetInBytes + 1),
        ) +
        1;
  }
}

class FfiConverterSequenceHeader {
  static List<Header> lift(RustBuffer buf) {
    return FfiConverterSequenceHeader.read(buf.asUint8List()).value;
  }

  static LiftRetVal<List<Header>> read(Uint8List buf) {
    List<Header> res = [];
    final length = buf.buffer.asByteData(buf.offsetInBytes).getInt32(0);
    int offset = buf.offsetInBytes + 4;
    for (var i = 0; i < length; i++) {
      final ret = FfiConverterHeader.read(Uint8List.view(buf.buffer, offset));
      offset += ret.bytesRead;
      res.add(ret.value);
    }
    return LiftRetVal(res, offset - buf.offsetInBytes);
  }

  static int write(List<Header> value, Uint8List buf) {
    buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, value.length);
    int offset = buf.offsetInBytes + 4;
    for (var i = 0; i < value.length; i++) {
      offset += FfiConverterHeader.write(
        value[i],
        Uint8List.view(buf.buffer, offset),
      );
    }
    return offset - buf.offsetInBytes;
  }

  static int allocationSize(List<Header> value) {
    return value
            .map((l) => FfiConverterHeader.allocationSize(l))
            .fold(0, (a, b) => a + b) +
        4;
  }

  static RustBuffer lower(List<Header> value) {
    final buf = Uint8List(allocationSize(value));
    write(value, buf);
    return toRustBuffer(buf);
  }
}

class FfiConverterUInt16 {
  static int lift(int value) => value;
  static LiftRetVal<int> read(Uint8List buf) {
    return LiftRetVal(buf.buffer.asByteData(buf.offsetInBytes).getUint16(0), 2);
  }

  static int lower(int value) {
    if (value < 0 || value > 65535) {
      throw ArgumentError("Value out of range for u16: " + value.toString());
    }
    return value;
  }

  static int allocationSize([int value = 0]) {
    return 2;
  }

  static int write(int value, Uint8List buf) {
    buf.buffer.asByteData(buf.offsetInBytes).setUint16(0, lower(value));
    return 2;
  }
}

class FfiConverterUint8List {
  static Uint8List lift(RustBuffer value) {
    return FfiConverterUint8List.read(value.asUint8List()).value;
  }

  static LiftRetVal<Uint8List> read(Uint8List buf) {
    final length = buf.buffer.asByteData(buf.offsetInBytes).getInt32(0);
    final bytes = Uint8List.fromList(
      Uint8List.view(buf.buffer, buf.offsetInBytes + 4, length),
    );
    return LiftRetVal(bytes, length + 4);
  }

  static RustBuffer lower(Uint8List value) {
    final buf = Uint8List(allocationSize(value));
    write(value, buf);
    return toRustBuffer(buf);
  }

  static int allocationSize([Uint8List? value]) {
    if (value == null) {
      return 4;
    }
    return 4 + value.length;
  }

  static int write(Uint8List value, Uint8List buf) {
    buf.buffer.asByteData(buf.offsetInBytes).setInt32(0, value.length);
    buf.setRange(4, 4 + value.length, value);
    return 4 + value.length;
  }
}

const _uniffiAssetId = "package:enclavia_dart/uniffi:enclavia_dart_ffi";
@Native<Uint64 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int uniffi_enclavia_ffi_fn_clone_client(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<Void Function(Uint64, Pointer<RustCallStatus>)>(assetId: _uniffiAssetId)
external void uniffi_enclavia_ffi_fn_free_client(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<Uint64 Function(RustBuffer, RustBuffer, RustBuffer)>(
  assetId: _uniffiAssetId,
)
external int uniffi_enclavia_ffi_fn_constructor_client_connect(
  RustBuffer url,
  RustBuffer pcrs,
  RustBuffer options,
);

@Native<Uint64 Function(Uint64, RustBuffer, RustBuffer, RustBuffer)>(
  assetId: _uniffiAssetId,
)
external int uniffi_enclavia_ffi_fn_method_client_fetch(
  int ptr,
  RustBuffer method,
  RustBuffer path,
  RustBuffer options,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_u8(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_u8(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_u8(int handle);

@Native<Uint8 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_u8(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_i8(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_i8(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_i8(int handle);

@Native<Int8 Function(Uint64, Pointer<RustCallStatus>)>(assetId: _uniffiAssetId)
external int ffi_enclavia_ffi_rust_future_complete_i8(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_u16(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_u16(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_u16(int handle);

@Native<Uint16 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_u16(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_i16(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_i16(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_i16(int handle);

@Native<Int16 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_i16(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_u32(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_u32(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_u32(int handle);

@Native<Uint32 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_u32(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_i32(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_i32(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_i32(int handle);

@Native<Int32 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_i32(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_u64(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_u64(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_u64(int handle);

@Native<Uint64 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_u64(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_i64(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_i64(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_i64(int handle);

@Native<Int64 Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external int ffi_enclavia_ffi_rust_future_complete_i64(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_f32(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_f32(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_f32(int handle);

@Native<Float Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external double ffi_enclavia_ffi_rust_future_complete_f32(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_f64(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_f64(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_f64(int handle);

@Native<Double Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external double ffi_enclavia_ffi_rust_future_complete_f64(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_rust_buffer(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_rust_buffer(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_rust_buffer(int handle);

@Native<RustBuffer Function(Uint64, Pointer<RustCallStatus>)>(
  assetId: _uniffiAssetId,
)
external RustBuffer ffi_enclavia_ffi_rust_future_complete_rust_buffer(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<
  Void Function(
    Uint64,
    Pointer<NativeFunction<UniffiRustFutureContinuationCallback>>,
    Uint64,
  )
>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_poll_void(
  int handle,
  Pointer<NativeFunction<UniffiRustFutureContinuationCallback>> callback,
  int callback_data,
);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_cancel_void(int handle);

@Native<Void Function(Uint64)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_free_void(int handle);

@Native<Void Function(Uint64, Pointer<RustCallStatus>)>(assetId: _uniffiAssetId)
external void ffi_enclavia_ffi_rust_future_complete_void(
  int handle,
  Pointer<RustCallStatus> uniffiStatus,
);

@Native<Uint16 Function()>(assetId: _uniffiAssetId)
external int uniffi_enclavia_ffi_checksum_method_client_fetch();

@Native<Uint16 Function()>(assetId: _uniffiAssetId)
external int uniffi_enclavia_ffi_checksum_constructor_client_connect();

@Native<Uint32 Function()>(assetId: _uniffiAssetId)
external int ffi_enclavia_ffi_uniffi_contract_version();

void _checkApiVersion() {
  final bindingsVersion = 30;
  final scaffoldingVersion = ffi_enclavia_ffi_uniffi_contract_version();
  if (bindingsVersion != scaffoldingVersion) {
    throw UniffiInternalError.panicked(
      "UniFFI contract version mismatch: bindings version \$bindingsVersion, scaffolding version \$scaffoldingVersion",
    );
  }
}

void _checkApiChecksums() {
  if (uniffi_enclavia_ffi_checksum_method_client_fetch() != 20199) {
    throw UniffiInternalError.panicked("UniFFI API checksum mismatch");
  }
  if (uniffi_enclavia_ffi_checksum_constructor_client_connect() != 41002) {
    throw UniffiInternalError.panicked("UniFFI API checksum mismatch");
  }
}

void ensureInitialized() {
  _checkApiVersion();
  _checkApiChecksums();
}

@Deprecated("Use ensureInitialized instead")
void initialize() {
  ensureInitialized();
}
