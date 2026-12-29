import 'package:flutter/services.dart';
import 'package:google_sign_in/google_sign_in.dart';
import '../../../../core/config/app_branding.dart';
import '../../../../core/network/api_endpoints.dart';
import '../../../../core/network/api_exceptions.dart';
import '../../../../core/network/api_result.dart';
import '../../../../core/network/dio_client.dart';
import '../../../../core/services/revenuecat_service.dart';
import '../../../../core/storage/token_storage.dart';
import '../../domain/repositories/auth_repository.dart';
import '../models/user_model.dart';

class AuthRepositoryImpl implements AuthRepository {
  final DioClient _dioClient;
  final TokenStorage _tokenStorage;
  final RevenueCatService _revenueCat;
  GoogleSignIn? _googleSignInOverride;
  GoogleSignIn? _resolvedGoogleSignIn;

  AuthRepositoryImpl({
    required DioClient dioClient,
    required TokenStorage tokenStorage,
    required RevenueCatService revenueCat,
    GoogleSignIn? googleSignIn,
  })  : _dioClient = dioClient,
        _tokenStorage = tokenStorage,
        _revenueCat = revenueCat,
        _googleSignInOverride = googleSignIn;

  Future<GoogleSignIn> _getGoogleSignInClient() async {
    if (_googleSignInOverride != null) return _googleSignInOverride!;
    if (_resolvedGoogleSignIn != null) return _resolvedGoogleSignIn!;

    String serverClientId = AppBranding.googleServerClientId.trim();
    if (serverClientId.isEmpty) {
      try {
        final cfg = await _dioClient.get(ApiEndpoints.authConfig);
        serverClientId = (cfg['googleClientId'] as String?)?.trim() ?? '';
      } catch (_) {
        // Fallback if offline or endpoint unreachable
      }
    }

    _resolvedGoogleSignIn = GoogleSignIn(
      scopes: const ['email', 'profile'],
      serverClientId: serverClientId.isNotEmpty ? serverClientId : null,
    );
    return _resolvedGoogleSignIn!;
  }

  @override
  Future<ApiResult<UserModel?>> checkSession() async {
    try {
      final token = await _tokenStorage.getToken();
      if (token == null || token.isEmpty) {
        return const ApiSuccess<UserModel?>(null);
      }
      final data = await _dioClient.get(ApiEndpoints.me);
      final user = UserModel.fromJson(
        (data['user'] is Map<String, dynamic>) ? data['user'] as Map<String, dynamic> : const {},
      );
      if (user.id.isEmpty) {
        await _tokenStorage.clearToken();
        return const ApiSuccess<UserModel?>(null);
      }
      await _revenueCat.logInUser(user.id);
      return ApiSuccess<UserModel?>(user);
    } on UnauthorizedException {
      await _tokenStorage.clearToken();
      return const ApiSuccess<UserModel?>(null);
    } on ApiException catch (e) {
      return ApiFailure<UserModel?>(e);
    } catch (e) {
      return ApiFailure<UserModel?>(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<AuthSessionModel>> login({
    required String email,
    required String password,
    String? timezone,
  }) async {
    try {
      final data = await _dioClient.post(
        ApiEndpoints.login,
        data: {
          'email': email.trim(),
          'password': password,
          if (timezone != null && timezone.isNotEmpty) 'timezone': timezone,
        },
      );
      final session = AuthSessionModel.fromJson(data);
      if (session.token.isEmpty || session.user.id.isEmpty) {
        return const ApiFailure(ServerException(message: 'Invalid login response from server.'));
      }
      await _tokenStorage.saveToken(session.token);
      await _revenueCat.logInUser(session.user.id);
      return ApiSuccess(session);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  String _generateDefaultName(String email) {
    final localPart = email.split('@').first;
    final cleaned = localPart
        .replaceAll(RegExp(r'[._-]+'), ' ')
        .replaceAll(RegExp(r'[^a-zA-Z\s]'), ' ')
        .replaceAll(RegExp(r'\s+'), ' ')
        .trim();
    if (cleaned.length >= 2) {
      final parts = cleaned.split(' ').take(3).map(
            (part) => part.isEmpty
                ? ''
                : '${part[0].toUpperCase()}${part.substring(1).toLowerCase()}',
          );
      final joined = parts.join(' ').trim();
      if (joined.length >= 2) {
        return joined.length > 40 ? joined.substring(0, 40) : joined;
      }
    }
    final suffix = (DateTime.now().millisecondsSinceEpoch % 9000) + 1000;
    return 'MemoUser $suffix';
  }

  @override
  Future<ApiResult<AuthSessionModel>> register({
    String? name,
    required String email,
    required String password,
    String? timezone,
  }) async {
    try {
      final trimmedName = name?.trim() ?? '';
      final resolvedName =
          trimmedName.length >= 2 ? trimmedName : _generateDefaultName(email.trim());
      final data = await _dioClient.post(
        ApiEndpoints.register,
        data: {
          'name': resolvedName,
          'email': email.trim(),
          'password': password,
          if (timezone != null && timezone.isNotEmpty) 'timezone': timezone,
        },
      );
      final session = AuthSessionModel.fromJson(data);
      if (session.token.isEmpty || session.user.id.isEmpty) {
        return const ApiFailure(
          ServerException(message: 'Invalid registration response from server.'),
        );
      }
      await _tokenStorage.saveToken(session.token);
      await _revenueCat.logInUser(session.user.id);
      return ApiSuccess(session);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<AuthSessionModel>> loginWithGoogle({String? timezone}) async {
    try {
      final googleClient = await _getGoogleSignInClient();

      // Always clear stale local Google Play Services session first so Android/iOS
      // never returns an expired cached 1-hour idToken and always shows account picker cleanly.
      await googleClient.signOut().catchError((_) => null);

      final account = await googleClient.signIn();
      if (account == null) {
        return const ApiFailure(
          ValidationException(message: 'Google sign-in was cancelled.'),
        );
      }

      var googleAuth = await account.authentication;
      var idToken = googleAuth.idToken;
      var accessToken = googleAuth.accessToken;

      // If Play Services returned an empty idToken from auth cache, force a cache clear & retry once
      if ((idToken == null || idToken.isEmpty) && (accessToken == null || accessToken.isEmpty)) {
        await account.clearAuthCache();
        googleAuth = await account.authentication;
        idToken = googleAuth.idToken;
        accessToken = googleAuth.accessToken;
      }

      if ((idToken == null || idToken.isEmpty) && (accessToken == null || accessToken.isEmpty)) {
        return const ApiFailure(
          ServerException(
            message: 'Unable to obtain Google credentials. Please check Google Play Services and try again.',
          ),
        );
      }

      Future<Map<String, dynamic>> exchangeTokens(String? idTok, String? accTok) {
        return _dioClient.post(
          ApiEndpoints.googleAuth,
          data: {
            if (idTok != null && idTok.isNotEmpty) 'idToken': idTok,
            if (accTok != null && accTok.isNotEmpty) 'accessToken': accTok,
            if (timezone != null && timezone.isNotEmpty) 'timezone': timezone,
          },
        );
      }

      Map<String, dynamic> data;
      try {
        data = await exchangeTokens(idToken, accessToken);
      } on UnauthorizedException {
        // Auto-recover once if Play Services handed back a stale token
        await account.clearAuthCache();
        final refreshed = await account.authentication;
        data = await exchangeTokens(refreshed.idToken, refreshed.accessToken);
      }

      final session = AuthSessionModel.fromJson(data);
      if (session.token.isEmpty || session.user.id.isEmpty) {
        return const ApiFailure(
          ServerException(message: 'Invalid Google sign-in response from server.'),
        );
      }
      await _tokenStorage.saveToken(session.token);
      await _revenueCat.logInUser(session.user.id);
      return ApiSuccess(session);
    } on PlatformException catch (e) {
      final codeLower = e.code.toLowerCase();
      final msgLower = (e.message ?? '').toLowerCase();
      if (codeLower.contains('cancel') ||
          msgLower.contains('cancel') ||
          msgLower.contains('12501')) {
        return const ApiFailure(
          ValidationException(message: 'Google sign-in was cancelled.'),
        );
      }
      if (codeLower.contains('network') || msgLower.contains('apiexception: 7')) {
        return const ApiFailure(
          NoInternetException(
            message: 'Network error connecting to Google Play Services. Check your connection and try again.',
          ),
        );
      }
      if (msgLower.contains('apiexception: 10') || msgLower.contains('developer_error')) {
        return const ApiFailure(
          ServerException(
            message: 'Google Sign-In configuration mismatch (Error 10: App Signing SHA-1). Please update the app or use email sign-in.',
          ),
        );
      }
      return ApiFailure(
        UnknownNetworkException(
          message: e.message ?? 'Google Sign-In failed (${e.code}). Please try again.',
        ),
      );
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      final text = e.toString().toLowerCase();
      if (text.contains('cancel') || text.contains('12501')) {
        return const ApiFailure(
          ValidationException(message: 'Google sign-in was cancelled.'),
        );
      }
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<String>> requestPasswordReset({required String email}) async {
    try {
      final data = await _dioClient.post(
        ApiEndpoints.forgotPassword,
        data: {'email': email.trim()},
      );
      final msg = (data['message'] as String?)?.trim() ??
          'If an account exists for this email, a 6-digit reset code has been sent.';
      return ApiSuccess(msg);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<String>> confirmPasswordReset({
    required String email,
    required String code,
    required String newPassword,
  }) async {
    try {
      final data = await _dioClient.post(
        ApiEndpoints.resetPassword,
        data: {
          'email': email.trim(),
          'code': code.trim(),
          'newPassword': newPassword,
        },
      );
      final msg = (data['message'] as String?)?.trim() ??
          'Password updated successfully. You can now sign in.';
      return ApiSuccess(msg);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<UserModel>> updateProfile({
    required String name,
    String? bio,
  }) async {
    try {
      final data = await _dioClient.patch(
        ApiEndpoints.me,
        data: {
          'name': name.trim(),
          if (bio != null) 'bio': bio.trim(),
        },
      );
      final user = UserModel.fromJson(
        (data['user'] is Map<String, dynamic>) ? data['user'] as Map<String, dynamic> : const {},
      );
      if (user.id.isEmpty) {
        return const ApiFailure(
          ServerException(message: 'Invalid profile update response from server.'),
        );
      }
      return ApiSuccess(user);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<String>> updateTimezone(String timezone) async {
    try {
      final data = await _dioClient.patch(
        ApiEndpoints.updateTimezone,
        data: {'timezone': timezone.trim()},
      );
      final tz = (data['timezone'] as String?)?.trim() ?? timezone.trim();
      return ApiSuccess(tz);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<void>> logout() async {
    try {
      await _tokenStorage.clearToken();
      await _revenueCat.logOutUser();
      final client = _googleSignInOverride ?? _resolvedGoogleSignIn;
      if (client != null) {
        await client.signOut().catchError((_) => null);
      }
      return const ApiSuccess<void>(null);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }

  @override
  Future<ApiResult<void>> purgeAccount() async {
    try {
      await _dioClient.delete(ApiEndpoints.me);
      await _tokenStorage.clearToken();
      await _revenueCat.logOutUser();
      final client = _googleSignInOverride ?? _resolvedGoogleSignIn;
      if (client != null) {
        await client.disconnect().catchError((_) => null);
        await client.signOut().catchError((_) => null);
      }
      return const ApiSuccess<void>(null);
    } on ApiException catch (e) {
      return ApiFailure(e);
    } catch (e) {
      return ApiFailure(UnknownNetworkException(message: e.toString()));
    }
  }
}
