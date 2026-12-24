package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.TokenRevogado;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;

public interface TokenRevogadoRepository
        extends JpaRepository<TokenRevogado, String> {

    // Excluir registros expirados
    @Modifying
    @Query("""
           DELETE FROM TokenRevogado t
           WHERE t.expiraEm < :limite
           """)
    int excluirTokensExpirados(
            @Param("limite") Instant limite
    );
}