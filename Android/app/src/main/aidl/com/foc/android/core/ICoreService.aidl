// FOC - Freedom Of Communication
// Copyright (C) 2026 lyt20
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under GNU AGPL v3.0 or later; see LICENSE for the full text.

package com.foc.android.core;

interface ICoreService {
    String getStatus();
    String unlock(String password);
    String createIdentity(String password);
    String lock();
    String changePassword(String oldPassword, String newPassword);
    String setOnline(boolean online);
    String relogin();
    String sendText(String peer, String text);
    String sendFile(String peer, String path, String name);
    String listContacts();
    String importData(String zipPath);
    String exportData(String zipPath);
    String getWebUrl();
    void setUiVisible(boolean visible);
}
