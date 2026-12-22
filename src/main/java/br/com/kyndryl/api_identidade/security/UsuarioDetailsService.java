
package br.com.kyndryl.api_identidade.security;

import br.com.kyndryl.api_identidade.entities.Usuario;
import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.entities.Permissao;
import br.com.kyndryl.api_identidade.repositories.UsuarioRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashSet;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class UsuarioDetailsService implements UserDetailsService {

    private final UsuarioRepository usuarioRepository;

    @Override
    public UserDetails loadUserByUsername(String login)
            throws UsernameNotFoundException {

        // Buscar usuário pelo login
        Usuario usuario = usuarioRepository
                .findByLogin(login)
                .orElseThrow(() -> new UsernameNotFoundException(
                        "Usuário não encontrado."
                ));

        // Criar conjunto de autoridades
        Set<GrantedAuthority> authorities = new HashSet<>();

        // Recuperar os perfis do usuário
        for (Perfil perfil : usuario.getPerfis()) {

            authorities.add(
                    new SimpleGrantedAuthority(
                            "ROLE_" + perfil.getNome().name()
                    )
            );

            // Recuperar as permissões de cada perfil
            for (Permissao permissao : perfil.getPermissoes()) {

                authorities.add(
                        new SimpleGrantedAuthority(
                                permissao.getNome()
                        )
                );
            }
        }

        // Retornar usuário para o Spring Security
        return User.builder()
                .username(usuario.getLogin())
                .password(usuario.getSenhaHash())
                .authorities(authorities)
                .disabled(!Boolean.TRUE.equals(usuario.getAtivo()))
                .build();
    }
}
