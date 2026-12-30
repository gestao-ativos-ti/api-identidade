package br.com.kyndryl.api_identidade.enums;

public enum TipoEventoAuditoria {

    // Autenticação e sessões
    LOGIN,
    LOGOUT,
    ALTERACAO_SENHA,
    INVALIDACAO_SESSAO,

    // Gerenciamento de usuários
    CADASTRO_USUARIO,
    ATUALIZACAO_USUARIO,
    ATIVACAO_USUARIO,
    DESATIVACAO_USUARIO,

    // Gerenciamento de perfis
    ATRIBUICAO_PERFIL,
    REMOCAO_PERFIL,

    // Gerenciamento de permissões
    ATRIBUICAO_PERMISSAO,
    REMOCAO_PERMISSAO,

    // Segurança
    TOKEN_REJEITADO,
    ACESSO_NEGADO,
    BLOQUEIO_TEMPORARIO,
    TENTATIVA_LOGIN_BLOQUEADO,

    // Auditoria
    CONSULTA_AUDITORIA
    }