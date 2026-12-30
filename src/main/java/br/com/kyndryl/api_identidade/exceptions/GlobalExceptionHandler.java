
package br.com.kyndryl.api_identidade.exceptions;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.security.authentication.AuthenticationServiceException;
import br.com.kyndryl.api_identidade.security.AuditoriaSeguranca;
import lombok.RequiredArgsConstructor;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@RestControllerAdvice
@RequiredArgsConstructor
public class GlobalExceptionHandler {


    private final AuditoriaSeguranca auditoriaSeguranca;
    private ResponseEntity<ApiError> construirResposta(
            HttpStatus status,
            String mensagem,
            HttpServletRequest request,
            Map<String, String> campos) {

        ApiError erro = new ApiError(
                Instant.now(),
                status.value(),
                status.getReasonPhrase(),
                mensagem,
                request.getRequestURI(),
                campos
        );

        return ResponseEntity.status(status).body(erro);
    }
    /*
    Esse método será reutilizado pelos demais tratamentos, evitando duplicação de código e aplicando o princípio DRY — Don't Repeat Yourself.
     */
    @ExceptionHandler(RecursoNaoEncontradoException.class)
    public ResponseEntity<ApiError> tratarRecursoNaoEncontrado(
            RecursoNaoEncontradoException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.NOT_FOUND,
                exception.getMessage(),
                request,
                Map.of()
        );
    }

    @ExceptionHandler(RegraNegocioException.class)
    public ResponseEntity<ApiError> tratarRegraNegocio(
            RegraNegocioException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.BAD_REQUEST,
                exception.getMessage(),
                request,
                Map.of()
        );
    }

    @ExceptionHandler(ConflitoException.class)
    public ResponseEntity<ApiError> tratarConflito(
            ConflitoException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.CONFLICT,
                exception.getMessage(),
                request,
                Map.of()
        );
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiError> tratarValidacao(
            MethodArgumentNotValidException exception,
            HttpServletRequest request) {

        Map<String, String> campos = new HashMap<>();

        exception.getBindingResult()
                .getFieldErrors()
                .forEach(erro -> campos.put(
                        erro.getField(),
                        erro.getDefaultMessage()
                ));

        return construirResposta(
                HttpStatus.BAD_REQUEST,
                "Erro de validação dos campos.",
                request,
                campos
        );
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ApiError> tratarAutenticacao(
            AuthenticationException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.UNAUTHORIZED,
                "Credenciais inválidas ou autenticação não permitida.",
                request,
                Map.of()
        );
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ApiError> tratarAcessoNegado(
            AccessDeniedException exception,
            HttpServletRequest request) {

        auditoriaSeguranca.registrarAcessoNegado(request);

        return construirResposta(
                HttpStatus.FORBIDDEN,
                "Você não possui autorização para esta operação.",
                request,
                Map.of()
        );
    }

    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<ApiError> tratarParametroInvalido(
            MethodArgumentTypeMismatchException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.BAD_REQUEST,
                "Parâmetro inválido: " + exception.getName(),
                request,
                Map.of()
        );
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiError> tratarJsonInvalido(
            HttpMessageNotReadableException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.BAD_REQUEST,
                "Corpo da requisição inválido ou malformado.",
                request,
                Map.of()
        );
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ApiError> tratarIntegridade(
            DataIntegrityViolationException exception,
            HttpServletRequest request) {

        return construirResposta(
                HttpStatus.CONFLICT,
                "A operação viola uma restrição de integridade dos dados.",
                request,
                Map.of()
        );
    }
    // Tratar conflitos de atualizações concorrentes
    @ExceptionHandler(OptimisticLockingFailureException.class)
    public ResponseEntity<ApiError> tratarConcorrencia(
            OptimisticLockingFailureException exception,
            HttpServletRequest request
    ) {

        return construirResposta(
                HttpStatus.CONFLICT,
                "O registro foi alterado por outra operação. "
                        + "Atualize os dados e tente novamente.",
                request,
                Map.of()
        );
    }

    // Tratar falhas internas durante a autenticação
    @ExceptionHandler(AuthenticationServiceException.class)
    public ResponseEntity<ApiError> tratarFalhaServicoAutenticacao(
            AuthenticationServiceException exception,
            HttpServletRequest request
    ) {

        return construirResposta(
                HttpStatus.INTERNAL_SERVER_ERROR,
                "Não foi possível concluir a autenticação.",
                request,
                Map.of()
        );
    }
}
