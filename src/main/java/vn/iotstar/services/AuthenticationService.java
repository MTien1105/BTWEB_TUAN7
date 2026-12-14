package vn.iotstar.services;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.JwtAuthenticationException;
import vn.iotstar.models.LoginResponse;
import vn.iotstar.models.LoginUserModel;
import vn.iotstar.models.RegisterUserModel;
import vn.iotstar.repository.UserRepository;

@Service
public class AuthenticationService {
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final TokenService tokenService;

    public AuthenticationService(
            UserRepository userRepository,
            AuthenticationManager authenticationManager,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            TokenService tokenService
    ) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.tokenService = tokenService;
    }

    public User signup(RegisterUserModel input) {
        User user = new User();
        user.setFullName(input.getFullName());
        user.setEmail(input.getEmail());
        user.setPassword(passwordEncoder.encode(input.getPassword()));

        return userRepository.save(user);
    }

    public User authenticate(LoginUserModel input) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        input.getEmail(),
                        input.getPassword()
                )
        );

        return userRepository.findByEmail(input.getEmail())
                .orElseThrow();
    }

    @Transactional
    public LoginResponse issueTokens(User user) {
        String accessToken = jwtService.generateToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        tokenService.saveUserToken(user, accessToken, TokenType.ACCESS, jwtService.extractExpiration(accessToken));
        tokenService.saveUserToken(user, refreshToken, TokenType.REFRESH, jwtService.extractExpiration(refreshToken));

        return LoginResponse.builder()
                .token(accessToken)
                .expiresIn(jwtService.getExpirationTime())
                .refreshToken(refreshToken)
                .refreshExpiresIn(jwtService.getRefreshExpirationTime())
                .build();
    }

    @Transactional
    public LoginResponse refreshToken(String refreshToken) {
        if (refreshToken == null || refreshToken.isBlank()) {
            throw new JwtAuthenticationException("Refresh token is required");
        }

        String tokenType = jwtService.extractTokenType(refreshToken);
        if (!"refresh".equals(tokenType)) {
            throw new JwtAuthenticationException("Provided token is not a refresh token");
        }

        String userEmail = jwtService.extractUsername(refreshToken);
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new JwtAuthenticationException("User not found"));

        if (!tokenService.isTokenActive(refreshToken) || !jwtService.isTokenValid(refreshToken, user)) {
            throw new JwtAuthenticationException("Refresh token is revoked or invalid");
        }

        // Revoke previous active tokens (rotation) before issuing new pair
        tokenService.revokeAllUserTokens(user);
        return issueTokens(user);
    }

    @Transactional
    public void revokeToken(String token) {
        if (token == null || token.isBlank()) {
            throw new JwtAuthenticationException("Token is required");
        }
        tokenService.revokeToken(token);
    }

    @Transactional
    public void revokeAllTokensForUser(String token) {
        if (token == null || token.isBlank()) {
            throw new JwtAuthenticationException("Token is required");
        }
        String userEmail = jwtService.extractUsername(token);
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new JwtAuthenticationException("User not found"));
        tokenService.revokeAllUserTokens(user);
    }
}
