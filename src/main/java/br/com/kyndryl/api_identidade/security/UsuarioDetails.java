package br.com.kyndryl.api_identidade.security;

import lombok.Getter;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.Collection;
import java.util.UUID;

@Getter
public class UsuarioDetails extends User {

    private final UUID id;
    private final Long versaoSessao;

    public UsuarioDetails(
            UUID id,
            String login,
            String senhaHash,
            boolean ativo,
            Long versaoSessao,
            Collection<? extends GrantedAuthority> authorities
    )
    {

        super(
                login,
                senhaHash,
                ativo,
                true,
                true,
                true,
                authorities
        );

        this.id = id;
        this.versaoSessao = versaoSessao;
    }
}