package vn.iotstar.controllers;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.Transactional;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import vn.iotstar.entity.User;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RefreshTokenRequest;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.models.RevokeTokenRequest;
import vn.iotstar.services.AuthenticationService;

import java.util.Map;

@RequestMapping("/auth")
@RestController
public class AuthenticationController {
    private final AuthenticationService authenticationService;

    public AuthenticationController(AuthenticationService authenticationService) {
        this.authenticationService = authenticationService;
    }

    @PostMapping("/signup")
    @Transactional
    public ResponseEntity<User> register(@RequestBody RegisterUserModel registerUser) {
        User registeredUser = authenticationService.signup(registerUser);
        return ResponseEntity.ok(registeredUser);
    }

    @PostMapping(path = "/login")
    @Transactional
    public ResponseEntity<LoginResponse> authenticate(@RequestBody LoginUserModel loginUser) {
        User authenticatedUser = authenticationService.authenticate(loginUser);
        return ResponseEntity.ok(authenticationService.issueTokens(authenticatedUser));
    }

    @PostMapping("/refresh")
    @Transactional
    public ResponseEntity<LoginResponse> refresh(@RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authenticationService.refreshToken(request.getRefreshToken()));
    }

    @PostMapping("/revoke")
    @Transactional
    public ResponseEntity<Map<String, String>> revoke(
            HttpServletRequest httpRequest,
            @RequestBody(required = false) RevokeTokenRequest request
    ) {
        String token = resolveToken(httpRequest, request);
        authenticationService.revokeToken(token);
        return ResponseEntity.ok(Map.of("message", "Token revoked successfully"));
    }

    @PostMapping("/logout")
    @Transactional
    public ResponseEntity<Map<String, String>> logout(
            HttpServletRequest httpRequest,
            @RequestBody(required = false) RevokeTokenRequest request
    ) {
        String token = resolveToken(httpRequest, request);
        authenticationService.revokeAllTokensForUser(token);
        return ResponseEntity.ok(Map.of("message", "Logged out and all active tokens revoked"));
    }

    private String resolveToken(HttpServletRequest httpRequest, RevokeTokenRequest request) {
        if (request != null && request.getToken() != null && !request.getToken().isBlank()) {
            return request.getToken();
        }
        String authHeader = httpRequest.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }
}
