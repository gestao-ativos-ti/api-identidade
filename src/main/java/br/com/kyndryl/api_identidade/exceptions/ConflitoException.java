package br.com.kyndryl.api_identidade.exceptions;

public class ConflitoException
        extends RuntimeException {

    public ConflitoException(String message) {

        super(message);
    }
}
