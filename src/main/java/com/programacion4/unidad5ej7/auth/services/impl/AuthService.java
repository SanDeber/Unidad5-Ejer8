package com.programacion4.unidad5ej7.auth.services.impl;

import com.programacion4.unidad5ej7.auth.dtos.request.LoginRequestDto;
import com.programacion4.unidad5ej7.auth.dtos.request.RefreshTokenRequestDto;
import com.programacion4.unidad5ej7.auth.dtos.request.RegisterRequestDto;
import com.programacion4.unidad5ej7.auth.dtos.response.AuthResponseDto;
import com.programacion4.unidad5ej7.auth.jwt.JwtProperties;
import com.programacion4.unidad5ej7.auth.jwt.JwtService;
import com.programacion4.unidad5ej7.auth.models.UserEntity;
import com.programacion4.unidad5ej7.auth.models.UserRole;
import com.programacion4.unidad5ej7.auth.repository.UserRepository;
import com.programacion4.unidad5ej7.config.exceptions.InvalidCredentialsException;
import com.programacion4.unidad5ej7.config.exceptions.UserAlreadyExistsException;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import lombok.AllArgsConstructor;
import com.programacion4.unidad5ej7.auth.services.interfaces.IAuthService;

@Service
@AllArgsConstructor
public class AuthService implements IAuthService {

	private static final String TOKEN_TYPE_BEARER = "Bearer";

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final AuthenticationManager authenticationManager;
	private final JwtService jwtService;
	private final JwtProperties jwtProperties;

	@Transactional
	@Override
	public void register(RegisterRequestDto request) {
		if (userRepository.existsByUsername(request.username())) {
			throw new UserAlreadyExistsException();
		}
		UserEntity user = UserEntity.builder()
				.username(request.username())
				.password(passwordEncoder.encode(request.password()))
				.role(UserRole.ROLE_USER)
				.build();
		userRepository.save(user);
	}

	@Override
	public AuthResponseDto login(LoginRequestDto request) {
		try {
			Authentication authentication = authenticationManager.authenticate(
				UsernamePasswordAuthenticationToken.unauthenticated(request.username(), request.password())
			);
			UserDetails principal = (UserDetails) authentication.getPrincipal();
			var roles = principal.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList();
			String accessToken = jwtService.generateAccessToken(principal.getUsername(), roles);
			String refreshToken = jwtService.generateRefreshToken(principal.getUsername());

			return new AuthResponseDto(
					accessToken,
					refreshToken,
					TOKEN_TYPE_BEARER,
					jwtProperties.accessExpirationMs(),
					jwtProperties.refreshExpirationMs());
		} catch (BadCredentialsException e) {
			throw new InvalidCredentialsException();
		}
	}

	@Override
	public AuthResponseDto refresh(RefreshTokenRequestDto request) {
		var claims = jwtService.parseValidClaims(request.refreshToken())
				.filter(jwtService::isRefreshToken)
				.orElseThrow(InvalidCredentialsException::new);

		String username = claims.getSubject();
		if (username == null || username.isBlank()) {
			throw new InvalidCredentialsException();
		}

		UserEntity user = userRepository.findByUsername(username)
				.orElseThrow(InvalidCredentialsException::new);
		var roles = java.util.List.of(user.getRole().name());

		String newAccessToken = jwtService.generateAccessToken(user.getUsername(), roles);
		return new AuthResponseDto(
				newAccessToken,
				null,
				TOKEN_TYPE_BEARER,
				jwtProperties.accessExpirationMs(),
				jwtProperties.refreshExpirationMs());
	}
}
