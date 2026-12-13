package com.shop.web;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ImportController extends BaseController {
    private static final String DEFAULT_CATALOG = "items: []";

    @PostMapping("/import")
    public String importCatalog(@RequestBody String body) {
        String text = body.isBlank() ? DEFAULT_CATALOG : body;
        Object catalog = parse(text);
        return catalog + " (" + body.length() + " bytes received)";
    }
}
