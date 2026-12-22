package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.Perfil;
import br.com.kyndryl.api_identidade.enums.TipoPerfil;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface PerfilRepository extends JpaRepository<Perfil, UUID> {

    Optional<Perfil> findByNome(TipoPerfil nome);

}
