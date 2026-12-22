/// The native integrity collector: measures what a challenge asks for and the
/// app enabled, and nothing else.
library;

import 'package:flutter/services.dart';

import 'assisted_taps.dart';
import 'errors.dart';

class NativeIntegrityCollector {
  static const MethodChannel _channel = MethodChannel('necessary/integrity_v1');

  /// [enabledMeasurements]: the personal measurements this app's developers
  /// allow; with [optionalProbes], what the backend asks for, the collector
  /// measures only what is in both.
  Future<Map<String, dynamic>> collect({
    required List<String> requiredProbes,
    required String challengeNonce,
    required List<String> enabledMeasurements,
    List<String> optionalProbes = const <String>[],
  }) async {
    // The taps an assistive service asks the app's widgets for, watched as
    // the touches are (Android).
    AssistedTaps.watch(on: enabledMeasurements.contains('accessibility'));
    try {
      final Map<String, dynamic>? value = await _channel
          .invokeMapMethod<String, dynamic>('collect', <String, dynamic>{
            'required_probes': requiredProbes,
            'challenge_nonce': challengeNonce,
            // What the server asks for and what this app allows; the native
            // collector measures only what is in both.
            'optional_probes': optionalProbes,
            'enabled_measurements': enabledMeasurements,
            // A tap that could not be told to the plugin: this scan's clicks
            // are left out.
            'clicks_lost': AssistedTaps.takeLost(),
          });
      if (value == null) {
        throw NativeKeyException(
          'EMPTY_INTEGRITY_RESPONSE',
          'The native integrity collector returned no measurements.',
        );
      }
      return value;
    } on MissingPluginException {
      throw NativeKeyException(
        'NATIVE_INTEGRITY_PLUGIN_MISSING',
        "The necessary plugin's integrity channel is not registered: perform a full rebuild.",
      );
    } on PlatformException catch (error) {
      throw NativeKeyException(
        error.code,
        error.message ?? 'The native integrity collector failed.',
      );
    }
  }

  /// Starts or stops counting how the app's screen is touched, for the
  /// accessibility measurement (Android collector 12): [DeviceTrust.start]
  /// starts it while the app enables that measurement, so that the counts run
  /// from then, not from the first scan; every scan does the same with what
  /// the app enables at the time. Stopped, what was counted is dropped.
  Future<void> watchTouches({required bool on}) async {
    AssistedTaps.watch(on: on);
    try {
      await _channel.invokeMethod<void>('watchTouches', <String, dynamic>{
        'on': on,
      });
    } on MissingPluginException {
      // iOS counts nothing: no other app runs an Accessibility service on an
      // iPhone, and its collector sends no accessibility measurement.
    }
  }

  /// Asks the person for the OS location permission and
  /// returns what the app now holds: precise, approximate or none. Only the
  /// app asks, from its own screen; a scan never prompts. On iOS, in a
  /// build with `NECESSARY_LOCATION=0`, it answers none without asking.
  Future<String> requestLocationPermission() async {
    try {
      return await _channel.invokeMethod<String>('requestLocationPermission') ??
          'none';
    } on PlatformException catch (error) {
      throw NativeKeyException(
        error.code,
        error.message ?? 'The location permission request failed.',
      );
    }
  }
}
