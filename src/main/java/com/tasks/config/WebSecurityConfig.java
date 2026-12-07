package com.tasks.config;
 
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
 
@Configuration
@EnableWebSecurity
public class WebSecurityConfig {
 
    @Autowired
    private JwtTokenProvider tokenProvider;
 
    @Autowired
    private UserDetailsService userDetailsService;
 
    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
 
    @Bean
    public AuthenticationProvider authenticationProvider() {
 
        DaoAuthenticationProvider daoAuthenticationProvider = new DaoAuthenticationProvider(passwordEncoder());
        daoAuthenticationProvider.setUserDetailsService(userDetailsService);
 
        return daoAuthenticationProvider;
 
    }
 
    @Bean
    public AuthenticationManager authenticationManager(HttpSecurity http) throws Exception {
 
        AuthenticationManagerBuilder authenticationManagerBuilder =
            http.getSharedObject(AuthenticationManagerBuilder.class);
 
        authenticationManagerBuilder.authenticationProvider(authenticationProvider());
 
        return authenticationManagerBuilder.build();
 
    }
 
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
 
        // NOTA: las rutas son relativas al context path (/tasks-service).
        // Las reglas se evalúan en orden y se aplica la PRIMERA que coincide.
 
        http.csrf((csrf) -> csrf.disable())
            .sessionManagement((sessionManagement) -> sessionManagement.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .addFilterBefore(new JwtAuthorizationFilter(tokenProvider, authenticationManager(http)), UsernamePasswordAuthenticationFilter.class)
            // Petición sin token a un recurso protegido -> 401 Unauthorized
            .exceptionHandling((exceptions) -> exceptions
                .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
            .authorizeHttpRequests((authorize) -> authorize
 
                // 1. Documentación de la API (Swagger)
                .requestMatchers(HttpMethod.GET, "/swagger-ui.html").permitAll()
                .requestMatchers(HttpMethod.GET, "/swagger-ui/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/v3/api-docs/**").permitAll()
 
                // 2. Recursos estáticos: página de la SPA, hojas de estilo, librerías y código JavaScript
                .requestMatchers(HttpMethod.GET, "/dashboard/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/css/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/webjars/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/react-libs/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/javascript-libs/**").permitAll()
                .requestMatchers(HttpMethod.GET, "/application/**").permitAll()
 
                // 3. Página de error de Spring Boot (para que los errores lleguen al cliente con su código real)
                .requestMatchers("/error").permitAll()
 
                // 4. API REST pública: login y consulta de proyectos y tareas
                .requestMatchers(HttpMethod.POST, "/api/login").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/projects").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/projects/*").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/projects/*/tasks").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/tasks").permitAll()
                .requestMatchers(HttpMethod.GET, "/api/tasks/*").permitAll()
 
                // 5. Todo lo demás exige un usuario autenticado (token JWT válido)
                .anyRequest().authenticated());
 
        return http.build();
 
    }
 
}
 
