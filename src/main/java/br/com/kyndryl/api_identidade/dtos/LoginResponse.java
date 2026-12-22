
package br.com.kyndryl.api_identidade.dtos;

public record LoginResponse(

        String token,
        String tipo,
        Long expiresIn

) {
    @Override
    public String toString() {
        return "LoginResponse[token protegido]";
    }
}
