package br.com.kyndryl.api_identidade.repositories;

import br.com.kyndryl.api_identidade.entities.TokenRevogado;

import org.springframework.data.jpa.repository.JpaRepository;

public interface TokenRevogadoRepository
        extends JpaRepository<TokenRevogado, String> {
}