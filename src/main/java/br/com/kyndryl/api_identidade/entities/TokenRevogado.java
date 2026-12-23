package br.com.kyndryl.api_identidade.entities;

import jakarta.persistence.*;

import lombok.Getter;
import lombok.Setter;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.time.Instant;

@Entity
@Table(name = "tokens_revogados")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class TokenRevogado {

    @Id
    @Column(nullable = false, length = 36)
    private String jti;

    @Column(
            name = "revogado_em",
            nullable = false
    )
    private Instant revogadoEm;

    @Column(
            name = "expira_em",
            nullable = false
    )
    private Instant expiraEm;
}