package vn.iotstar.exceptions;

public class JwtTokenExpiredException extends JwtAuthenticationException {
    public JwtTokenExpiredException(String message) {
        super(message);
    }
}
