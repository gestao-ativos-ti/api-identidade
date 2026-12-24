package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.Usuario;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

import java.util.Optional;
import java.util.UUID;

public interface UsuarioRepository extends JpaRepository<Usuario, UUID> {

    Optional<Usuario> findByLogin(String login);

    boolean existsByLogin(String login);

    @Query("""
       SELECT DISTINCT u
       FROM Usuario u
       JOIN u.perfis p
       WHERE p.id = :perfilId
       """)
    List<Usuario> buscarUsuariosPorPerfil(
            @Param("perfilId") UUID perfilId
    );

}
