package br.com.kyndryl.api_identidade.enums;

public enum ResultadoControleLogin {

    // Tentativa incorreta contabilizada
    FALHA_REGISTRADA,

    // Limite de tentativas atingido
    BLOQUEIO_APLICADO,

    // Conta que já estava bloqueada
    CONTA_BLOQUEADA,

    // Usuário não localizado
    USUARIO_NAO_ENCONTRADO
}