package com.shop.web;

import org.acme.yamlish.Yamlish;

public abstract class BaseController {
    protected Object parse(String text) {
        return Yamlish.load(text);
    }
}
