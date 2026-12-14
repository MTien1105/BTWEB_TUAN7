package vn.iotstar.services;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.iotstar.entity.Token;
import vn.iotstar.entity.TokenType;
import vn.iotstar.entity.User;
import vn.iotstar.exceptions.JwtAuthenticationException;
import vn.iotstar.repository.TokenRepository;

import java.util.Date;
import java.util.List;

@Service
public class TokenService {
    private final TokenRepository tokenRepository;

    public TokenService(TokenRepository tokenRepository) {
        this.tokenRepository = tokenRepository;
    }

    @Transactional
    public Token saveUserToken(User user, String jwtToken, TokenType tokenType, Date expiresAt) {
        Token token = Token.builder()
                .user(user)
                .token(jwtToken)
                .tokenType(tokenType)
                .revoked(false)
                .expired(false)
                .expiresAt(expiresAt)
                .build();
        return tokenRepository.save(token);
    }

    public boolean isTokenActive(String tokenValue) {
        return tokenRepository.findByToken(tokenValue)
                .map(t -> !t.isRevoked() && !t.isExpired())
                .orElse(false);
    }

    @Transactional
    public void revokeToken(String tokenValue) {
        Token storedToken = tokenRepository.findByToken(tokenValue)
                .orElseThrow(() -> new JwtAuthenticationException("Token not found in database"));
        storedToken.setRevoked(true);
        storedToken.setExpired(true);
        tokenRepository.save(storedToken);
    }

    @Transactional
    public void revokeAllUserTokens(User user) {
        List<Token> validUserTokens = tokenRepository.findAllByUserIdAndRevokedFalseAndExpiredFalse(user.getId());
        if (validUserTokens.isEmpty()) {
            return;
        }
        validUserTokens.forEach(token -> {
            token.setRevoked(true);
            token.setExpired(true);
        });
        tokenRepository.saveAll(validUserTokens);
    }
}
